package net.rafalohaki.veloauth.i18n;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;
import org.slf4j.Logger;

import java.text.MessageFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Formats localized templates (placeholder normalization, apostrophe escaping) and renders
 * them for players, keeping substituted arguments literal so they cannot inject color codes.
 */
final class MessageFormatting {

    private static final Pattern MINIMESSAGE_HEX_COLOR = Pattern.compile("(?i)<#([0-9a-f]{6})>");
    private static final Pattern SECTION_LEGACY_CODE = Pattern.compile("(?i)§([0-9a-fk-orx#])");
    private static final Pattern AMPERSAND_LEGACY_CODE = Pattern.compile(
            "(?i)&(?:#[0-9a-f]{6}|x(?:&[0-9a-f]){6}|[0-9a-fk-or])");
    // Match Character.isDigit(char) from the original UTF-16 placeholder scanner.
    private static final Pattern INDEXED_PLACEHOLDER =
            Pattern.compile("\\{[\\p{Nd}&&[\\x{0}-\\x{FFFF}]]++}");
    private static final String LITERAL_AMPERSAND_MARKER = "\uFDD0";
    private static final String LITERAL_SECTION_MARKER = "\uFDD1";
    private static final String LITERAL_MINIMESSAGE_HEX_MARKER = "\uFDD2";
    private static final LegacyComponentSerializer LEGACY_COMPONENT_SERIALIZER =
            LegacyComponentSerializer.builder().character('&').hexColors().build();
    private static final Map<String, String> NORMALIZED_PATTERN_CACHE = new ConcurrentHashMap<>();

    private MessageFormatting() {
    }

    /** Formats with positional arguments, returning the raw text when the template is malformed. */
    static String format(Logger logger, String message, String key, Object... args) {
        if (args.length == 0) {
            return message;
        }

        try {
            String pattern = message.indexOf('{') < 0 && message.indexOf('\'') < 0
                    ? message
                    : NORMALIZED_PATTERN_CACHE.computeIfAbsent(
                            message, MessageFormatting::normalizeMessageFormatPattern);
            return MessageFormat.format(pattern, args);
        } catch (IllegalArgumentException e) {
            logger.warn("Failed to format message '{}': {}", key, e.getMessage());
            return message;
        }
    }

    static Component parseWithColors(String text, NamedTextColor fallbackColor) {
        if (text == null || text.isEmpty()) {
            return Component.empty();
        }

        String normalizedText = MINIMESSAGE_HEX_COLOR.matcher(text).replaceAll("&#$1");
        normalizedText = SECTION_LEGACY_CODE.matcher(normalizedText).replaceAll("&$1");
        if (AMPERSAND_LEGACY_CODE.matcher(normalizedText).find()) {
            return LEGACY_COMPONENT_SERIALIZER.deserialize(normalizedText);
        }
        return Component.text(normalizedText, fallbackColor);
    }

    static Object[] protectArguments(Object[] args) {
        if (args.length == 0) {
            return args;
        }

        Object[] protectedArgs = args.clone();
        for (int index = 0; index < protectedArgs.length; index++) {
            Object argument = protectedArgs[index];
            if (argument instanceof String stringArgument) {
                protectedArgs[index] = protectArgument(stringArgument);
            } else if (argument instanceof Character characterArgument) {
                protectedArgs[index] = protectArgument(characterArgument.toString());
            }
        }
        return protectedArgs;
    }

    private static String protectArgument(String argument) {
        return argument
                .replace("&", LITERAL_AMPERSAND_MARKER)
                .replace("§", LITERAL_SECTION_MARKER)
                .replace("<#", LITERAL_MINIMESSAGE_HEX_MARKER);
    }

    static Component restoreArguments(Component component) {
        return component
                .replaceText(builder -> builder.matchLiteral(LITERAL_AMPERSAND_MARKER).replacement("&"))
                .replaceText(builder -> builder.matchLiteral(LITERAL_SECTION_MARKER).replacement("§"))
                .replaceText(builder -> builder.matchLiteral(LITERAL_MINIMESSAGE_HEX_MARKER).replacement("<#"));
    }

    static void clearPatternCache() {
        NORMALIZED_PATTERN_CACHE.clear();
    }

    private static String normalizeMessageFormatPattern(String message) {
        return escapeMessageFormatApostrophes(convertBracePlaceholders(message));
    }

    private static String convertBracePlaceholders(String message) {
        if (message.indexOf("{}") < 0 || INDEXED_PLACEHOLDER.matcher(message).find()) {
            return message;
        }

        StringBuilder sb = new StringBuilder(message.length() + 8);
        int start = 0;
        int index = 0;
        int pos;
        while ((pos = message.indexOf("{}", start)) >= 0) {
            sb.append(message, start, pos);
            sb.append('{').append(index++).append('}');
            start = pos + 2;
        }
        sb.append(message.substring(start));
        return sb.toString();
    }

    private static String escapeMessageFormatApostrophes(String message) {
        if (message.indexOf('\'') < 0) {
            return message;
        }

        StringBuilder sb = new StringBuilder(message.length() + 8);
        // While loop instead of for: doubled apostrophes ("''") consume two chars in one step,
        // which the for-loop variable would otherwise have to be reassigned to track.
        int index = 0;
        while (index < message.length()) {
            char character = message.charAt(index);
            if (character != '\'') {
                sb.append(character);
                index++;
            } else if (index + 1 < message.length() && message.charAt(index + 1) == '\'') {
                sb.append("''");
                index += 2;
            } else {
                sb.append("''");
                index++;
            }
        }
        return sb.toString();
    }
}
