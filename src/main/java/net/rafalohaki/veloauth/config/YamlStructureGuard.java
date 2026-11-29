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

    private static final Pattern KEY_AND_REMAINDER = Pattern.compile(
            "^([ \\t]*)([\"']?)([A-Za-z0-9_-]+)\\2[ \\t]*:(.*)$");
    private static final Set<String> MAP_KEYS = Set.of(
            "database", "postgresql", "cache", "auth-server", "embedded", "picolimbo",
            "connection", "security", "password-policy", "premium", "resolver", "floodgate",
            "alerts", "discord", "audit-log", "two-factor", "report", "updates");
    private static final Set<String> REQUIRED_SCALAR_KEYS = Set.of(
            "mode", "strict-forced-hosts", "global-fallback");

    private YamlStructureGuard() {
    }

    static void validate(Path configFile) throws IOException {
        List<String> lines = Files.readAllLines(configFile, StandardCharsets.UTF_8);
        for (int index = 0; index < lines.size(); index++) {
            Matcher candidate = KEY_AND_REMAINDER.matcher(lines.get(index));
            if (candidate.matches()
                    && isGuardedKey(candidate.group(3))
                    && isNullValue(candidate.group(4))
                    && !hasNestedValue(lines, index + 1, candidate.group(1).length())) {
                throw new IllegalArgumentException(
                        "Config key '" + candidate.group(3) + "' must not be an explicit YAML null");
            }
        }
    }

    private static boolean isGuardedKey(String key) {
        return MAP_KEYS.contains(key) || REQUIRED_SCALAR_KEYS.contains(key);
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
