#import <Foundation/Foundation.h>
#import <Security/Security.h>

static BOOL StoreSessionCredential(NSString *value) {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: @"org.example.menubar.session",
        (__bridge id)kSecAttrAccount: @"default",
    };
    SecItemDelete((__bridge CFDictionaryRef)query);
    NSMutableDictionary *insert = [query mutableCopy];
    insert[(__bridge id)kSecValueData] = [value dataUsingEncoding:NSUTF8StringEncoding];
    insert[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    return SecItemAdd((__bridge CFDictionaryRef)insert, NULL) == errSecSuccess;
}

// Migrates preferences written by the 1.x releases into the 2.x layout.
@interface PreferencesMigrator : NSObject
- (void)migrateFromLegacyFile:(NSURL *)legacyURL;
@end

@implementation PreferencesMigrator

- (void)migrateFromLegacyFile:(NSURL *)legacyURL {
    NSData *data = [NSData dataWithContentsOfURL:legacyURL];
    if (data == nil) {
        return;
    }
    NSSet *allowed = [NSSet setWithObjects:[NSDictionary class], [NSString class], [NSNumber class], nil];
    NSError *error = nil;
    NSDictionary *legacy = [NSKeyedUnarchiver unarchivedObjectOfClasses:allowed fromData:data error:&error];
    if (![legacy isKindOfClass:[NSDictionary class]]) {
        NSLog(@"Preference migration skipped: %@", error.localizedDescription);
        return;
    }
    NSString *session = legacy[@"session"];
    if ([session isKindOfClass:[NSString class]] && session.length > 0 && !StoreSessionCredential(session)) {
        NSLog(@"%@", @"Could not move the session credential to the keychain");
    }
    [[NSUserDefaults standardUserDefaults] setBool:YES forKey:@"didMigrateLegacyPreferences"];
    NSString *summary = legacy[@"migrationNote"] ?: @"migrated";
    NSLog(@"%@", summary);
}

@end
