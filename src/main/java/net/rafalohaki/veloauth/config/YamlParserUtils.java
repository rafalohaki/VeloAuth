package net.rafalohaki.veloauth.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;
import java.util.function.Function;

/**
 * Utility methods for parsing YAML configuration values.
 * Extracted from Settings for single-responsibility and reuse.
 *
 * <p>The {@code getX} methods resolve one key and log a missing map or key; the
 * {@code parseX} methods coerce an already resolved raw value. Section binding uses the
 * latter, so both paths share the same conversion and warning behaviour.
 */
final class YamlParserUtils {

    private static final Logger logger = LoggerFactory.getLogger(YamlParserUtils.class);
    private static final Object ABSENT = new Object();

    private YamlParserUtils() {}

    static String getString(Map<String, Object> map, String key, String defaultValue) {
        Object value = resolve(map, key, "String", defaultValue);
        return value == ABSENT ? defaultValue : parseString(value, key, defaultValue);
    }

    static String parseString(Object value, String key, String defaultValue) {
        if (value == null) {
            return defaultValue;
        }
        try {
            return value.toString();
        } catch (Exception _) {
            logger.warn("Error converting value to string for key '{}', using default: {}", key, defaultValue);
            return defaultValue;
        }
    }

    static int getInt(Map<String, Object> map, String key, int defaultValue) {
        Object value = resolve(map, key, "Int", defaultValue);
        return value == ABSENT ? defaultValue : parseInt(value, key, defaultValue);
    }

    static int parseInt(Object value, String key, int defaultValue) {
        return parseNumber(value, key, defaultValue, "integer",
                Number::intValue, Integer::parseInt);
    }

    static long getLong(Map<String, Object> map, String key, long defaultValue) {
        Object value = resolve(map, key, "Long", defaultValue);
        return value == ABSENT ? defaultValue : parseLong(value, key, defaultValue);
    }

    static long parseLong(Object value, String key, long defaultValue) {
        return parseNumber(value, key, defaultValue, "long",
                Number::longValue, Long::parseLong);
    }

    static boolean getBoolean(Map<String, Object> map, String key, boolean defaultValue) {
        Object value = resolve(map, key, "Boolean", defaultValue);
        return value == ABSENT ? defaultValue : parseBoolean(value, key, defaultValue);
    }

    static boolean parseBoolean(Object value, String key, boolean defaultValue) {
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof Boolean bool) {
            return bool;
        }
        String normalized = value.toString().trim();
        if ("true".equalsIgnoreCase(normalized)) {
            return true;
        }
        if ("false".equalsIgnoreCase(normalized)) {
            return false;
        }
        logger.warn("Invalid boolean value for key '{}': {}, using default: {}", key, value, defaultValue);
        return defaultValue;
    }

    static double getDouble(Map<String, Object> map, String key, double defaultValue) {
        Object value = resolve(map, key, "Double", defaultValue);
        return value == ABSENT ? defaultValue : parseDouble(value, key, defaultValue);
    }

    static double parseDouble(Object value, String key, double defaultValue) {
        return parseNumber(value, key, defaultValue, "double",
                Number::doubleValue, Double::parseDouble);
    }

    private static <T extends Number> T parseNumber(
            Object value,
            String key,
            T defaultValue,
            String valueName,
            Function<Number, T> fromNumber,
            Function<String, T> parser) {
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof Number number) {
            return fromNumber.apply(number);
        }
        try {
            return parser.apply(value.toString());
        } catch (NumberFormatException _) {
            logger.warn("Invalid " + valueName + " value for key '{}': {}, using default: {}",
                    key, value, defaultValue);
            return defaultValue;
        }
    }

    private static Object resolve(
            Map<String, Object> map,
            String key,
            String methodName,
            Object defaultValue) {
        if (map == null || key == null) {
            logger.warn("Null map or key in get{}, using default: {}", methodName, defaultValue);
            return ABSENT;
        }
        Object value = map.get(key);
        return value == null ? ABSENT : value;
    }
}
