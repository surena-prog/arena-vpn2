/* Minimal jni.h stub: enough to type-check the JNI bridge in this sandbox,
 * which has no Android NDK. Signatures mirror the real header. */
#ifndef _JNI_STUB_H
#define _JNI_STUB_H
#include <stdint.h>
#include <stddef.h>

typedef int8_t   jbyte;
typedef int32_t  jint;
typedef int64_t  jlong;
typedef uint16_t jchar;
typedef int16_t  jshort;
typedef float    jfloat;
typedef double   jdouble;
typedef jint     jsize;

typedef unsigned char jboolean;
#define JNI_TRUE 1
#define JNI_FALSE 0

struct _jobject;
typedef struct _jobject *jobject;
typedef jobject jclass;
typedef jobject jstring;
typedef jobject jarray;
typedef jobject jobjectArray;
typedef jarray  jbyteArray;
typedef jarray  jlongArray;
typedef jarray  jintArray;

struct JNINativeInterface_;
typedef const struct JNINativeInterface_ *JNIEnv;

struct JNINativeInterface_ {
    jint (*GetVersion)(JNIEnv *);
    jclass (*FindClass)(JNIEnv *, const char *);
    jsize (*GetArrayLength)(JNIEnv *, jarray);
    jbyte *(*GetByteArrayElements)(JNIEnv *, jbyteArray, jboolean *);
    void (*ReleaseByteArrayElements)(JNIEnv *, jbyteArray, jbyte *, jint);
    void (*GetByteArrayRegion)(JNIEnv *, jbyteArray, jsize, jsize, jbyte *);
    void (*SetByteArrayRegion)(JNIEnv *, jbyteArray, jsize, jsize, const jbyte *);
    void (*SetLongArrayRegion)(JNIEnv *, jlongArray, jsize, jsize, const jlong *);
    jboolean (*ExceptionCheck)(JNIEnv *);
    void (*ExceptionClear)(JNIEnv *);
    const char *(*GetStringUTFChars)(JNIEnv *, jstring, jboolean *);
    void (*ReleaseStringUTFChars)(JNIEnv *, jstring, const char *);
    jstring (*NewStringUTF)(JNIEnv *, const char *);
    jint (*ThrowNew)(JNIEnv *, jclass, const char *);
    jobject (*GetObjectArrayElement)(struct JNINativeInterface_ *, jobjectArray, jsize);
    void (*DeleteLocalRef)(struct JNINativeInterface_ *, jobject);
    jstring (*NewStringUTF2)(void);
};

#define JNIEXPORT
#define JNICALL
#endif
