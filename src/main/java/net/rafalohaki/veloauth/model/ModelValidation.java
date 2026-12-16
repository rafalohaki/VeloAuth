package net.rafalohaki.veloauth.model;

import net.rafalohaki.veloauth.util.UuidUtils;

/**
 * Field validation shared by the ORMLite model beans and the cache value objects.
 * Every caller passes its own error message, so the exceptions observed by callers
 * keep their original text.
 */
final class ModelValidation {

    private ModelValidation() {
    }

    static <T> T requireNonNull(T value, String errorMessage) {
        if (value == null) {
            throw new IllegalArgumentException(errorMessage);
        }
        return value;
    }

    static String requireNonBlank(String value, String errorMessage) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(errorMessage);
        }
        return value;
    }

    static String requireValidUuid(String value, String errorMessage) {
        if (UuidUtils.parseUuidSafely(value) == null) {
            throw new IllegalArgumentException(errorMessage);
        }
        return value;
    }

    static String normalizeOptionalUuid(String value, String errorMessage) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return requireValidUuid(value, errorMessage);
    }
}
