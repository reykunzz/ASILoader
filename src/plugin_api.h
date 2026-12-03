#pragma once

#define ASILOADER_API_VERSION 1

#ifdef __cplusplus
extern "C" {
#endif

struct ASIPluginInfo
{
    int apiVersion;
    const char* name;
    const char* version;
};

typedef bool (*ASIPluginInitFn)();

#ifdef __cplusplus
}
#endif
