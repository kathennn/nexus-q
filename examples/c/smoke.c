// Smoke test for the C SDK.
// See docs/C_SDK.md for build and run instructions.
// Run with a fresh temporary HOME: this example removes a fixed vault filename.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nexusq.h"

int main(void) {
    printf("nexusq version: %s\n", nexusq_version());
    const char *backend = nexusq_backend_name();
    int experimental = nexusq_backend_is_experimental();
    if (backend == NULL || backend[0] == '\0' ||
        experimental != 0) {
        fprintf(stderr, "invalid PQC backend metadata\n");
        return 1;
    }
    printf("PQC backend: %s\n", backend);

    const char *home = getenv("HOME");
    if (home == NULL) {
        fprintf(stderr, "HOME is not set\n");
        return 1;
    }

    char path[512];
    snprintf(path, sizeof(path), "%s/nexusq_c_smoke.nqv", home);

    const char *password = "smoke-test";
    const char *label = "c-smoke";

    remove(path);

    int rc = nexusq_vault_create(path, password, label);
    if (rc != 0) {
        fprintf(stderr, "vault create failed: %s\n", nexusq_last_error_message());
        return 1;
    }
    printf("vault created at %s\n", path);

    int version = nexusq_vault_format_version(path);
    if (version != 2) {
        fprintf(stderr, "format check failed: %s\n", nexusq_last_error_message());
        remove(path);
        return 1;
    }
    printf("vault format version: %d\n", version);

    remove(path);
    printf("cleaned up\n");
    return 0;
}
