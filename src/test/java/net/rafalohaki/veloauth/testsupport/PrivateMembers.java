package net.rafalohaki.veloauth.testsupport;

import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Field;
import java.lang.reflect.Method;

/** Reaches private state that a test cannot set up or observe through the regular API. */
public final class PrivateMembers {

    private PrivateMembers() {
    }

    /** Reads a private field. Pass {@code null} as the target for a static field. */
    @SuppressWarnings("unchecked")
    public static <T> T read(Class<?> owner, Object target, String fieldName) throws ReflectiveOperationException {
        return (T) field(owner, fieldName).get(target);
    }

    public static void write(Class<?> owner, Object target, String fieldName, Object value)
            throws ReflectiveOperationException {
        field(owner, fieldName).set(target, value);
    }

    public static Method method(Class<?> owner, String name, Class<?>... parameterTypes)
            throws NoSuchMethodException {
        return open(owner.getDeclaredMethod(name, parameterTypes));
    }

    private static Field field(Class<?> owner, String name) throws NoSuchFieldException {
        return open(owner.getDeclaredField(name));
    }

    @SuppressWarnings("java:S3011") // The only place in the tests that opens private members
    public static <T extends AccessibleObject> T open(T member) {
        member.setAccessible(true); // NOPMD - this is the purpose of the class
        return member;
    }
}
