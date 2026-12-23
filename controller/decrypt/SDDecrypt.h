//
//  SDDecrypt.h
//  controller
//
//  App Decrypt feature. Decrypts an installed App Store app (that you own,
//  on this device) into an IPA, by launching it and reading its already
//  FairPlay-decrypted __TEXT out of memory through the existing RemoteCall
//  primitive. Does not modify the kernel exploit — it only calls it.
//

#ifndef SDDecrypt_h
#define SDDecrypt_h

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// phase: 0 = copying bundle, 1 = decrypting binaries, 2 = packing IPA
typedef void (^SDDecryptLog)(NSString *line, BOOL isError);
typedef void (^SDDecryptProgress)(int phase, int done, int total);

// All user-installed (App Store) apps, each as
// @{ @"name": NSString, @"bundleID": NSString, @"path": NSString(.app path) }.
NSArray<NSDictionary *> *SDListUserApps(void);

// Decrypts the app bundle at bundlePath into outDir and returns the IPA path,
// or nil on failure. decrypted/failed receive per-binary counts (may be NULL).
// Requires the DarkSword exploit to be ready (ds_is_ready()).
NSString * _Nullable SDDecryptApp(NSString *bundlePath,
                                  NSString *bundleID,
                                  NSString *outDir,
                                  int * _Nullable decrypted,
                                  int * _Nullable failed,
                                  SDDecryptLog _Nullable logcb,
                                  SDDecryptProgress _Nullable progresscb);

NS_ASSUME_NONNULL_END

#endif /* SDDecrypt_h */
