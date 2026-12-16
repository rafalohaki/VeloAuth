package net.rafalohaki.veloauth.connection;

/** Failure-path collaborators of one backend transfer attempt. */
record TransferFailureHandlers(AuthServerFallback fallback, BackendTimeoutRetry timeoutRetry) {
}
