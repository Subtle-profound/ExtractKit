/* ExtractKit UI — JNI bridge (C).
 * Rust 侧只导出 C ABI（extractkit_ui_global_*），jstring <-> char* 的转换必须由真正的 JNI 代码完成。
 * 旧版 jni.rs 把 jstring 指针当 char* 直接读，JVM 给的是对象句柄，一读即 SIGSEGV。
 */
#include <jni.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

char *extractkit_ui_global_snapshot(void);
char *extractkit_ui_global_call(const char *method, const char *args, long long now_ms);
void extractkit_ui_string_free(char *value);

#ifdef __cplusplus
}
#endif

static jstring to_jstring(JNIEnv *env, char *owned) {
    if (owned == NULL) {
        return NULL;
    }
    jstring out = (*env)->NewStringUTF(env, owned);
    extractkit_ui_string_free(owned);
    return out;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)vm;
    (void)reserved;
    return JNI_VERSION_1_6;
}

JNIEXPORT jstring JNICALL
Java_com_extractkit_app_RustUi_extractkit_1ui_1global_1snapshot(JNIEnv *env, jobject self) {
    (void)self;
    return to_jstring(env, extractkit_ui_global_snapshot());
}

JNIEXPORT jstring JNICALL
Java_com_extractkit_app_RustUi_extractkit_1ui_1global_1call(JNIEnv *env, jobject self,
                                                       jstring method, jstring args, jlong now_ms) {
    (void)self;
    if (method == NULL) {
        return NULL;
    }
    const char *m = (*env)->GetStringUTFChars(env, method, NULL);
    const char *a = (args == NULL) ? NULL : (*env)->GetStringUTFChars(env, args, NULL);
    char *raw = extractkit_ui_global_call(m, a == NULL ? "{}" : a, (long long)now_ms);
    if (m != NULL) {
        (*env)->ReleaseStringUTFChars(env, method, m);
    }
    if (a != NULL) {
        (*env)->ReleaseStringUTFChars(env, args, a);
    }
    return to_jstring(env, raw);
}
