package net.rafalohaki.veloauth.database;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.sql.SQLException;

/**
 * Holds the same exclusive file lock H2 takes on an open {@code .mv.db} file, so a database that
 * is still in use by another proxy (or another plugin in this JVM) is never upgraded underneath it.
 *
 * <p>While the lock is held the file must only be read through {@link #copyTo(Path)}: on POSIX
 * systems closing any other handle to the file would silently release the lock, and on Windows
 * the lock blocks reads through other handles.
 */
final class ExclusiveDatabaseFile implements AutoCloseable {

    private static final String MV_DB_SUFFIX = ".mv.db";
    private static final String LOCK_DB_SUFFIX = ".lock.db";

    private final Path file;
    private final FileChannel channel;
    private final FileState expectedState;

    /** Shows whether another proxy replaced or changed the file; reading it opens no file handle. */
    record FileState(long size, FileTime modified) {
        static FileState of(Path file) throws IOException {
            BasicFileAttributes attributes = Files.readAttributes(file, BasicFileAttributes.class);
            return new FileState(attributes.size(), attributes.lastModifiedTime());
        }
    }

    private ExclusiveDatabaseFile(Path file, FileChannel channel, FileState expectedState) {
        this.file = file;
        this.channel = channel;
        this.expectedState = expectedState;
    }

    /**
     * Locks the file, or fails when it is in use or no longer in the state the caller inspected.
     *
     * @param inspected state read before the caller decided that the file needs an upgrade
     */
    static ExclusiveDatabaseFile lock(Path file, FileState inspected) throws SQLException {
        String fileName = file.getFileName().toString();
        if (fileName.endsWith(MV_DB_SUFFIX)) {
            Path lockFile = file.resolveSibling(
                    fileName.substring(0, fileName.length() - MV_DB_SUFFIX.length()) + LOCK_DB_SUFFIX);
            if (Files.exists(lockFile)) {
                throw new SQLException("Refusing to upgrade H2 database " + file + " while lock file "
                        + lockFile + " exists. Stop any other proxy using this database first. "
                        + "If none is running, the file was left by a crash: delete it and start again.");
            }
        }
        FileChannel channel = null;
        try {
            channel = FileChannel.open(file, StandardOpenOption.READ, StandardOpenOption.WRITE);
            FileLock lock = channel.tryLock();
            if (lock != null) {
                ExclusiveDatabaseFile locked = new ExclusiveDatabaseFile(file, channel, inspected);
                locked.requireUnchanged();
                return locked;
            }
        } catch (OverlappingFileLockException e) {
            closeQuietly(channel);
            throw inUse(file, e);
        } catch (IOException e) {
            closeQuietly(channel);
            throw new SQLException("Cannot lock H2 database " + file + " for upgrade: " + e, e);
        }
        closeQuietly(channel);
        throw inUse(file, null);
    }

    Path file() {
        return file;
    }

    /** Copies the locked file through the locking channel. */
    void copyTo(Path target) throws IOException {
        try (FileChannel output = FileChannel.open(
                target, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            long size = channel.size();
            long position = 0L;
            while (position < size) {
                long transferred = channel.transferTo(position, size - position, output);
                if (transferred <= 0L) {
                    throw new IOException("Unexpected end of file while copying " + file);
                }
                position += transferred;
            }
        }
    }

    /**
     * Replaces the locked file with {@code replacement} and returns the backup of the original.
     *
     * <p>The backup is complete before a single atomic rename puts the replacement in place, so
     * the database path always points at either the original or the upgraded file, even if the
     * process is killed at any point. A file that another proxy upgraded first is left alone.
     */
    Path replaceWith(Path replacement, String backupSuffix) throws IOException {
        try (FileChannel upgraded = FileChannel.open(replacement, StandardOpenOption.WRITE)) {
            upgraded.force(true);
        }
        Path backup = createBackup(backupSuffix);
        try {
            // Windows cannot replace a file that is still open and locked.
            close();
            requireUnchanged();
            moveReplacing(replacement, file);
        } catch (IOException | RuntimeException e) {
            deleteQuietly(backup, e);
            throw e;
        }
        return backup;
    }

    private void requireUnchanged() throws IOException {
        if (!expectedState.equals(FileState.of(file))) {
            throw new IOException("the file was changed by another proxy during the upgrade; "
                    + "stop the other proxy and start this one again");
        }
    }

    private Path createBackup(String suffix) throws IOException {
        Path backup = nextAvailableBackupPath(suffix);
        try {
            Files.createLink(backup, file);
            return backup;
        } catch (IOException | UnsupportedOperationException _) {
            // Not every filesystem supports hard links; fall back to a full copy.
        }
        try {
            copyTo(backup);
            try (FileChannel copied = FileChannel.open(backup, StandardOpenOption.WRITE)) {
                copied.force(true);
            }
            return backup;
        } catch (FileAlreadyExistsException e) {
            // Another proxy just created this backup, so it must not be deleted.
            throw e;
        } catch (IOException | RuntimeException e) {
            deleteQuietly(backup, e);
            throw e;
        }
    }

    private Path nextAvailableBackupPath(String suffix) {
        String baseName = file.getFileName() + suffix;
        Path candidate = file.resolveSibling(baseName);
        for (int counter = 1; Files.exists(candidate); counter++) {
            candidate = file.resolveSibling(baseName + "." + counter);
        }
        return candidate;
    }

    private static void moveReplacing(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException _) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static SQLException inUse(Path file, Throwable cause) {
        return new SQLException("Refusing to upgrade H2 database " + file
                + " because it is in use. Stop any other proxy or tool using this database first.", cause);
    }

    private static void deleteQuietly(Path path, Exception primary) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException cleanupFailure) {
            primary.addSuppressed(cleanupFailure);
        }
    }

    private static void closeQuietly(FileChannel channel) {
        if (channel == null) {
            return;
        }
        try {
            channel.close();
        } catch (IOException _) {
            // The lock attempt already failed; report that instead.
        }
    }

    @Override
    public void close() throws IOException {
        channel.close();
    }
}
