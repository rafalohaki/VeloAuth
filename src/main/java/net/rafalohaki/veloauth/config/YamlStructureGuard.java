package net.rafalohaki.veloauth.config;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Preserves the legacy distinction between missing settings and explicit YAML nulls. The key and
 * raw value are captured by a linear pattern; the value itself is classified in plain Java.
 */
final class YamlStructureGuard {

    private static final String UPDATES_SECTION = "updates";
    private static final Pattern KEY_AND_REMAINDER = Pattern.compile(
            "^([ \\t]*)([\"']?)([A-Za-z0-9_-]+)\\2[ \\t]*:(.*)$");
    private static final Set<String> MAP_KEYS = Set.of(
            "database", "postgresql", "cache", "auth-server", "embedded", "picolimbo",
            "connection", "security", "password-policy", "premium", "resolver", "floodgate",
            "alerts", "discord", "audit-log", "two-factor", "report", UPDATES_SECTION);
    private static final Set<String> REQUIRED_SCALAR_KEYS = Set.of(
            "mode", "strict-forced-hosts", "global-fallback");
    private static final Set<String> UPDATES_SCALAR_KEYS = Set.of("check-enabled");

    private YamlStructureGuard() {
    }

    static void validate(Path configFile) throws IOException {
        List<String> lines = Files.readAllLines(configFile, StandardCharsets.UTF_8);
        for (int index = 0; index < lines.size(); index++) {
            Matcher candidate = KEY_AND_REMAINDER.matcher(lines.get(index));
            if (!candidate.matches() || !isNullValue(candidate.group(4))) {
                continue;
            }
            int indentation = candidate.group(1).length();
            String path = guardedNullPath(lines, index, candidate.group(3), indentation);
            if (path != null && !hasNestedValue(lines, index + 1, indentation)) {
                throw new IllegalArgumentException(
                        "Config key '" + path + "' must not be an explicit YAML null");
            }
        }
    }

    /**
     * The configuration path of a key whose explicit YAML null must be rejected, or {@code null}
     * when the key is left to the lenient readers. Bare guarded keys keep their historical
     * meaning; {@code updates.check-enabled} is guarded only inside the {@code updates} section so
     * that the lenient {@code premium.check-enabled} keeps accepting an explicit null.
     */
    private static String guardedNullPath(
            List<String> lines,
            int lineIndex,
            String key,
            int indentation) {
        if (isGuardedKey(key)) {
            return key;
        }
        if (UPDATES_SCALAR_KEYS.contains(key)
                && isInsideSection(lines, lineIndex, indentation, UPDATES_SECTION)) {
            return UPDATES_SECTION + '.' + key;
        }
        return null;
    }

    private static boolean isGuardedKey(String key) {
        return MAP_KEYS.contains(key) || REQUIRED_SCALAR_KEYS.contains(key);
    }

    /**
     * Whether the key at {@code keyIndex} is nested directly under the nearest enclosing block
     * key {@code section}. YAML block structure is indentation-based, so the first non-blank line
     * above the key with a smaller indentation is its parent key.
     */
    private static boolean isInsideSection(
            List<String> lines,
            int keyIndex,
            int keyIndentation,
            String section) {
        int parentIndex = parentKeyIndex(lines, keyIndex, keyIndentation);
        if (parentIndex < 0) {
            return false;
        }
        Matcher ancestor = KEY_AND_REMAINDER.matcher(lines.get(parentIndex));
        return ancestor.matches() && section.equals(ancestor.group(3));
    }

    private static int parentKeyIndex(List<String> lines, int keyIndex, int keyIndentation) {
        int index = keyIndex - 1;
        while (index >= 0
                && (isBlankOrComment(lines.get(index))
                        || leadingWhitespace(lines.get(index)) >= keyIndentation)) {
            index--;
        }
        return index;
    }

    /**
     * The text of an unquoted value exactly as written, or {@code null} when the key is not
     * present in block style.
     *
     * @param path key names from the root section to the value
     */
    static String plainText(List<String> lines, List<String> path) {
        for (int index = 0; index < lines.size(); index++) {
            Matcher candidate = KEY_AND_REMAINDER.matcher(lines.get(index));
            if (candidate.matches() && hasPath(lines, index, path)) {
                return withoutComment(candidate.group(4)).strip();
            }
        }
        return null;
    }

    private static boolean hasPath(List<String> lines, int keyIndex, List<String> path) {
        int index = keyIndex;
        for (int depth = path.size() - 1; depth >= 0; depth--) {
            Matcher key = index < 0 ? null : KEY_AND_REMAINDER.matcher(lines.get(index));
            if (key == null || !key.matches() || !path.get(depth).equals(key.group(3))) {
                return false;
            }
            index = parentKeyIndex(lines, index, key.group(1).length());
        }
        return index < 0;
    }

    /** YAML starts a comment only at a {@code #} that follows whitespace. */
    private static String withoutComment(String remainder) {
        for (int index = 1; index < remainder.length(); index++) {
            if (remainder.charAt(index) == '#' && Character.isWhitespace(remainder.charAt(index - 1))) {
                return remainder.substring(0, index);
            }
        }
        return remainder;
    }

    private static boolean isNullValue(String remainder) {
        String value = remainder.strip();
        int commentStart = value.indexOf('#');
        if (commentStart >= 0) {
            value = value.substring(0, commentStart);
        }
        value = value.strip();
        return value.isEmpty()
                || "~".equals(value)
                || "null".equalsIgnoreCase(value);
    }

    private static boolean hasNestedValue(
            List<String> lines,
            int firstCandidate,
            int parentIndentation) {
        int index = firstCandidate;
        while (index < lines.size() && isBlankOrComment(lines.get(index))) {
            index++;
        }
        return index < lines.size()
                && leadingWhitespace(lines.get(index)) > parentIndentation;
    }

    private static boolean isBlankOrComment(String line) {
        String trimmed = line.trim();
        return trimmed.isEmpty() || trimmed.startsWith("#");
    }

    private static int leadingWhitespace(String line) {
        int index = 0;
        while (index < line.length()) {
            char current = line.charAt(index);
            if (current != ' ' && current != '\t') {
                break;
            }
            index++;
        }
        return index;
    }
}
