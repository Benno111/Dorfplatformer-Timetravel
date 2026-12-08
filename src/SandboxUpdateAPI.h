#ifndef DF_SANDBOX_UPDATE_API_H
#define DF_SANDBOX_UPDATE_API_H
#include <stdint.h>
#define DF_UPDATE_READY 0u
#define DF_UPDATE_CHECKING 1u
#define DF_UPDATE_CURRENT 2u
#define DF_UPDATE_AVAILABLE 3u
#define DF_UPDATE_ERROR 4u
#define DF_UPDATE_NOT_CONFIGURED 5u
#define DF_UPDATE_DOWNLOADING 6u
#define DF_UPDATE_STAGED 7u
#define DF_UPDATE_STAGE_ERROR 8u
#define DF_UPDATE_CHECK 1u
#define DF_UPDATE_SELECT_STABLE 2u
#define DF_UPDATE_SELECT_PRERELEASE 3u
#define DF_UPDATE_SELECT_NIGHTLY 4u
#define DF_UPDATE_IS_STABLE 5u
#define DF_UPDATE_IS_PRERELEASE 6u
#define DF_UPDATE_IS_NIGHTLY 7u
#define DF_UPDATE_STAGE 8u
/* No executable paths, command lines, download URLs or credentials cross this
   interface. The sandbox owns the configured endpoint and selected package. */
typedef struct DFSandboxUpdateStatus {
    uint32_t struct_size, state;
    char current_sandbox[32];
    char latest_game[128];
    char latest_sandbox[32];
    char detail[512];
    char notes[2048];
    uint32_t progress_percent;
} DFSandboxUpdateStatus;
#endif
