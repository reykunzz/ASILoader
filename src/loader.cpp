#include "loader.h"

#include <dlfcn.h>
#include <string>

extern void WriteASILog(const std::string& message);

static void* g_testHandle = nullptr;

bool LoadTestLibrary(const char* path)
{
    if (!path || !*path)
        return false;

    if (g_testHandle)
    {
        WriteASILog("Test library already loaded");
        return true;
    }

    dlerror();

    g_testHandle = dlopen(path, RTLD_NOW | RTLD_LOCAL);

    if (!g_testHandle)
    {
        const char* error = dlerror();
        WriteASILog(std::string("dlopen failed: ") +
                    (error ? error : "unknown error"));
        return false;
    }

    WriteASILog("Test library loaded successfully");

    dlerror();

    using TestFunction = int (*)();

    TestFunction test = reinterpret_cast<TestFunction>(
        dlsym(g_testHandle, "ASILoaderTest")
    );

    const char* error = dlerror();

    if (error || !test)
    {
        WriteASILog(std::string("dlsym failed: ") +
                    (error ? error : "symbol not found"));
        dlclose(g_testHandle);
        g_testHandle = nullptr;
        return false;
    }

    int result = test();

    WriteASILog("ASILoaderTest returned: " +
                std::to_string(result));

    return true;
}
