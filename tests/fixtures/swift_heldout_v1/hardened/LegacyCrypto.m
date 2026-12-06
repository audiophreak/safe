#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCrypto.h>

// Reads the encrypted bookmarks file and computes its integrity tag.
// Format: 16-byte IV followed by AES-256-CBC ciphertext; the tag is HMAC-SHA256.
@interface LegacyCrypto : NSObject
+ (NSString *)integrityTagForData:(NSData *)data key:(NSData *)macKey;
+ (NSData *)decryptBookmarks:(NSData *)payload key:(NSData *)key;
@end

@implementation LegacyCrypto

+ (NSString *)integrityTagForData:(NSData *)data key:(NSData *)macKey {
    unsigned char tag[CC_SHA256_DIGEST_LENGTH];
    CCHmac(kCCHmacAlgSHA256, macKey.bytes, macKey.length, data.bytes, data.length, tag);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", tag[i]];
    }
    return hex;
}

+ (NSData *)decryptBookmarks:(NSData *)payload key:(NSData *)key {
    if (key.length != kCCKeySizeAES256 || payload.length <= kCCBlockSizeAES128) {
        return nil;
    }
    NSData *iv = [payload subdataWithRange:NSMakeRange(0, kCCBlockSizeAES128)];
    NSData *ciphertext = [payload subdataWithRange:NSMakeRange(kCCBlockSizeAES128,
                                                               payload.length - kCCBlockSizeAES128)];
    NSMutableData *plaintext = [NSMutableData dataWithLength:ciphertext.length];
    size_t moved = 0;
    CCCryptorStatus status = CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                     key.bytes, key.length, iv.bytes,
                                     ciphertext.bytes, ciphertext.length,
                                     plaintext.mutableBytes, plaintext.length, &moved);
    if (status != kCCSuccess) {
        return nil;
    }
    plaintext.length = moved;
    return plaintext;
}

@end
