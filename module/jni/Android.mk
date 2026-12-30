LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := chunqiu_rkp_hook
LOCAL_SRC_FILES := rkp_hook.cpp
LOCAL_CPP_FEATURES := exceptions rtti
LOCAL_CXX_STL := c++_static
LOCAL_CXXFLAGS := -std=c++17 -fexceptions -frtti -fvisibility=hidden
LOCAL_LDFLAGS := -Wl,--gc-sections -Wl,--exclude-libs,ALL
LOCAL_LDLIBS := -llog
include $(BUILD_SHARED_LIBRARY)
