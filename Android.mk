LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)

LOCAL_MODULE := ASILoader

LOCAL_SRC_FILES := \
    main.cpp \
    src/scanner.cpp \
    src/loader.cpp \
    mod/logger.cpp

LOCAL_CFLAGS += -O2 -DNDEBUG
LOCAL_CPPFLAGS += -std=c++17 -Wall -Wextra

LOCAL_C_INCLUDES += $(LOCAL_PATH)
LOCAL_LDLIBS += -llog -ldl

include $(BUILD_SHARED_LIBRARY)
