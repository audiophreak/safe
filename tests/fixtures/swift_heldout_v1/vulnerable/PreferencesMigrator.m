#import <Foundation/Foundation.h>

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
    NSDictionary *legacy = [NSKeyedUnarchiver unarchiveObjectWithData:data];
    if (![legacy isKindOfClass:[NSDictionary class]]) {
        return;
    }
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    NSString *token = legacy[@"session"];
    if (token.length > 0) {
        [defaults setObject:token forKey:@"sessionToken"];
    }
    [defaults setBool:YES forKey:@"didMigrateLegacyPreferences"];
    NSString *summary = legacy[@"migrationNote"] ?: @"migrated";
    NSLog(summary);
}

@end
