package net.rafalohaki.veloauth.config;

import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.RecordComponent;
import java.util.Map;
import java.util.Set;

/**
 * Reads YAML map sections into the immutable configuration records. Each absent key keeps the
 * value from the target record, so a reload retains the defaults of every setting the operator
 * removed, exactly like the explicit reads it replaces.
 */
final class SectionBinder {

    private static final Object ABSENT = new Object();

    private SectionBinder() {}

    static Map<String, Object> mapSectionOrEmpty(
            Map<String, Object> parent,
            String key,
            String path) {
        if (!parent.containsKey(key)) {
            return Map.of();
        }
        return requireMap(parent.get(key), "Config section '" + path + ":'");
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> requireMap(Object value, String location) {
        if (!(value instanceof Map<?, ?>)) {
            throw new IllegalArgumentException(location + " must be a YAML map");
        }
        return (Map<String, Object>) value;
    }

    static <T extends Record> T read(
            Class<T> type,
            T target,
            Map<String, Object> parent,
            String sectionKey,
            String path) {
        return read(type, target, parent, sectionKey, path, Set.of());
    }

    static <T extends Record> T read(Map<String, Object> parent, T target) {
        return read(parent, target, Set.of());
    }

    static <T extends Record> T read(
            Map<String, Object> parent,
            T target,
            Set<String> strictBooleans) {
        Class<T> type = recordType(target);
        String sectionKey = yamlSection(type).section();
        if (sectionKey.isEmpty()) {
            throw new IllegalStateException(type.getSimpleName() + " does not declare a section name");
        }
        return read(type, target, parent, sectionKey, sectionKey, strictBooleans);
    }

    static <T extends Record> T read(
            Class<T> type,
            T target,
            Map<String, Object> parent,
            String sectionKey,
            String path,
            Set<String> strictBooleans) {
        Map<String, Object> section = mapSectionOrEmpty(parent, sectionKey, path);
        return section.isEmpty()
                ? target
                : type.cast(bind(type, target, section, path, strictBooleans));
    }

    static <T extends Record> T readValues(
            Class<T> type,
            T target,
            Map<String, Object> values,
            String path) {
        return type.cast(bind(type, target, values, path, Set.of()));
    }

    private static Record bind(
            Class<?> type,
            Record target,
            Map<String, Object> values,
            String path,
            Set<String> strictBooleans) {
        YamlSection section = yamlSection(type);
        RecordComponent[] components = type.getRecordComponents();
        String[] yamlKeys = section.value();
        if (yamlKeys.length != components.length) {
            throw new IllegalStateException(type.getSimpleName() + " declares " + yamlKeys.length
                    + " YAML keys for " + components.length + " components");
        }
        Class<?>[] parameterTypes = new Class<?>[components.length];
        Object[] arguments = new Object[components.length];
        for (int index = 0; index < components.length; index++) {
            parameterTypes[index] = components[index].getType();
            arguments[index] = readComponent(
                    components[index], yamlKeys[index], target, values, path, strictBooleans);
        }
        return instantiate(type, parameterTypes, arguments);
    }

    private static Object readComponent(
            RecordComponent component,
            String yamlKey,
            Record target,
            Map<String, Object> values,
            String path,
            Set<String> strictBooleans) {
        Object fallback = componentValue(component, target);
        Class<?> componentType = component.getType();
        if (componentType.isRecord()) {
            return readNested(componentType, fallback, yamlKey, values, path, strictBooleans);
        }
        Object value = lookup(values, yamlKey, path);
        if (value == ABSENT) {
            return fallback;
        }
        return parse(componentType, value, yamlKey, path, fallback, strictBooleans);
    }

    private static Object readNested(
            Class<?> type,
            Object fallback,
            String yamlKey,
            Map<String, Object> values,
            String path,
            Set<String> strictBooleans) {
        if (yamlSection(type).inline()) {
            return bind(type, (Record) fallback, values, path, strictBooleans);
        }
        Object value = lookup(values, yamlKey, path);
        if (value == ABSENT) {
            return fallback;
        }
        String nestedPath = path + '.' + yamlKey;
        Map<String, Object> section = requireMap(value, "Config section '" + nestedPath + ":'");
        return section.isEmpty() ? fallback : bind(type, (Record) fallback, section, nestedPath, strictBooleans);
    }

    private static Object parse(
            Class<?> type,
            Object value,
            String key,
            String path,
            Object fallback,
            Set<String> strictBooleans) {
        if (type == String.class) {
            return YamlParserUtils.parseString(value, key, (String) fallback);
        }
        if (type == int.class || type == Integer.class) {
            return YamlParserUtils.parseInt(value, key, (Integer) fallback);
        }
        if (type == long.class || type == Long.class) {
            return YamlParserUtils.parseLong(value, key, (Long) fallback);
        }
        if (type == double.class || type == Double.class) {
            return YamlParserUtils.parseDouble(value, key, (Double) fallback);
        }
        if (type == boolean.class || type == Boolean.class) {
            return strictBooleans.contains(key)
                    ? strictBoolean(value, key, path)
                    : YamlParserUtils.parseBoolean(value, key, (Boolean) fallback);
        }
        throw new IllegalStateException("Unsupported configuration value type: " + type.getName());
    }

    private static boolean strictBoolean(Object value, String key, String path) {
        if (value instanceof Boolean bool) {
            return bool;
        }
        throw new IllegalArgumentException(path + "." + key + " must be true or false, got: "
                + value + " (" + value.getClass().getSimpleName() + ")");
    }

    private static Object lookup(Map<String, Object> values, String key, String path) {
        String[] parts = key.split("\\.");
        Map<String, Object> current = values;
        String currentPath = path;
        for (int index = 0; index < parts.length; index++) {
            String part = parts[index];
            if (!current.containsKey(part)) {
                return ABSENT;
            }
            Object value = current.get(part);
            if (index == parts.length - 1) {
                return value;
            }
            currentPath = currentPath + '.' + part;
            current = requireMap(value, "Config section '" + currentPath + ":'");
        }
        return ABSENT;
    }

    private static Object componentValue(RecordComponent component, Record target) {
        try {
            return component.getAccessor().invoke(target);
        } catch (IllegalAccessException | InvocationTargetException e) {
            throw new IllegalStateException("Cannot read component " + component.getName(), e);
        }
    }

    @SuppressWarnings({"unchecked", "PMD.PreserveStackTrace"}) // The unwrapped cause keeps its trace.
    private static <T extends Record> T instantiate(
            Class<?> type,
            Class<?>[] parameterTypes,
            Object[] arguments) {
        try {
            Constructor<T> constructor = (Constructor<T>) type.getDeclaredConstructor(parameterTypes);
            return constructor.newInstance(arguments);
        } catch (NoSuchMethodException | InstantiationException | IllegalAccessException e) {
            throw new IllegalStateException("Cannot instantiate " + type.getName(), e);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException runtime) {
                throw runtime;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new IllegalStateException("Cannot instantiate " + type.getName(), cause);
        }
    }

    @SuppressWarnings("unchecked")
    private static <T extends Record> Class<T> recordType(T target) {
        return (Class<T>) target.getClass();
    }

    private static YamlSection yamlSection(Class<?> type) {
        YamlSection section = type.getAnnotation(YamlSection.class);
        if (section == null) {
            throw new IllegalStateException(type.getSimpleName() + " is missing @YamlSection");
        }
        return section;
    }
}
