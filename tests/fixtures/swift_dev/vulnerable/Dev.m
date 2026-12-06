#import <Foundation/Foundation.h>
#include <CommonCrypto/CommonDigest.h>
void runIt(NSString *cmd) {
    NSTask *t = [[NSTask alloc] init];
    [t setLaunchPath:@"/bin/sh"];
    [t setArguments:@[@"-c", cmd]];
    [t launch];
    system([cmd UTF8String]);
    NSString *p = @"/tmp/devapp.plist";
    id o = [NSKeyedUnarchiver unarchiveObjectWithFile:p];
    unsigned char md[16]; CC_MD5("x", 1, md);
    [[NSUserDefaults standardUserDefaults] setObject:cmd forKey:@"userPassword"];
    chmod("/tmp/x", 0777);
    NSLog(cmd);
}
