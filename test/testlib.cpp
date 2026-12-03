#include "../src/plugin_api.h"

extern "C" bool ASIPlugin_Init()
{
    return true;
}

extern "C" const ASIPluginInfo* ASIPlugin_GetInfo()
{
    static const ASIPluginInfo info = {
        ASILOADER_API_VERSION,
        "ASILoader Test Plugin",
        "1.0"
    };

    return &info;
}
