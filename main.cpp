#include <string>
#include <android/log.h>
#include <fstream>
#include <mod/amlmod.h>
#include <mod/logger.h>
#include "src/scanner.h"
#include "src/loader.h"

MYMOD(asiloader.android, ASILoader, 0.1, ReyyXSA)

static std::string g_asiPath;

void WriteASILog(const std::string& message)
{
    __android_log_print(ANDROID_LOG_INFO, "ASILoader", "%s", message.c_str());
    std::ofstream log(g_asiPath + "/ASILoader.log", std::ios::app);
    if (log.is_open())
    {
        log << message << std::endl;
        log.flush();
    }
    else
    {
        __android_log_print(ANDROID_LOG_ERROR, "ASILoader", "Gagal membuka file: %s/ASILoader.log", g_asiPath.c_str());
    }
}

const char* GetASILoaderPath()
{
    return g_asiPath.c_str();
}

ON_MOD_LOAD()
{
    logger->SetTag("ASI Loader");

    if (!aml)
    {
        logger->Error("AML interface unavailable");
        return;
    }

    const char* path = aml->GetInternalModsPath();

    if (!path || !*path)
    {
        logger->Error("AML mods path unavailable");
        return;
    }

    g_asiPath = "/storage/emulated/0/Android_unprotected/data/com.rockstargames.gtasa/mods";

    WriteASILog("================================");
    WriteASILog("ASI Loader initialized");
    WriteASILog("AML Mods Path: " + g_asiPath);

    logger->Info("ASI Loader initialized");
    ScanASI();
    LoadTestLibrary((g_asiPath + "/libASILoaderTest.so").c_str());
}
