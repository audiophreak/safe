#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCrypto.h>

// Reads the 1.x encrypted bookmarks file and computes its integrity tag.
@interface LegacyCrypto : NSObject
+ (NSString *)integrityTagForData:(NSData *)data;
+ (NSData *)decryptBookmarks:(NSData *)ciphertext key:(NSData *)key;
@end

@implementation LegacyCrypto

+ (NSString *)integrityTagForData:(NSData *)data {
    unsigned char digest[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA1_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA1_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

+ (NSData *)decryptBookmarks:(NSData *)ciphertext key:(NSData *)key {
    NSMutableData *plaintext = [NSMutableData dataWithLength:ciphertext.length];
    size_t moved = 0;
    CCCryptorStatus status = CCCrypt(kCCDecrypt, kCCAlgorithmDES, kCCOptionPKCS7Padding | kCCOptionECBMode,
                                     key.bytes, key.length, NULL,
                                     ciphertext.bytes, ciphertext.length,
                                     plaintext.mutableBytes, plaintext.length, &moved);
    if (status != kCCSuccess) {
        return nil;
    }
    plaintext.length = moved;
    return plaintext;
}

@end
