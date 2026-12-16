package net.rafalohaki.veloauth.listener;

/** Renders a throwable as a log-safe cause: its message when present, else its simple class name. */
final class ThrowableDescription {

    private ThrowableDescription() {
    }

    static String describe(Throwable throwable) {
        if (throwable == null) {
            return "unknown cause";
        }
        String message = throwable.getMessage();
        if (message != null && !message.isBlank()) {
            return message;
        }
        return throwable.getClass().getSimpleName();
    }
}
