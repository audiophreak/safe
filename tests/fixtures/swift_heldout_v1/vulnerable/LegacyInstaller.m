#import <Foundation/Foundation.h>
#include <stdio.h>
#include <stdlib.h>

// Copies the bundled command-line tool into place on older macOS releases.
@interface LegacyInstaller : NSObject
- (BOOL)installToolAtPath:(NSString *)sourcePath error:(NSError **)error;
- (NSString *)installedToolVersion:(NSString *)toolPath;
@end

@implementation LegacyInstaller

- (BOOL)installToolAtPath:(NSString *)sourcePath error:(NSError **)error {
    NSString *stagingPath = @"/tmp/example-menubar-tool";
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm removeItemAtPath:stagingPath error:nil];
    if (![fm copyItemAtPath:sourcePath toPath:stagingPath error:error]) {
        return NO;
    }
    NSDictionary *attributes = @{NSFilePosixPermissions: @(0777)};
    if (![fm setAttributes:attributes ofItemAtPath:stagingPath error:error]) {
        return NO;
    }
    NSString *command = [NSString stringWithFormat:@"/usr/bin/ditto '%@' /usr/local/bin/example-tool", stagingPath];
    int status = system([command UTF8String]);
    return status == 0;
}

- (NSString *)installedToolVersion:(NSString *)toolPath {
    NSString *command = [NSString stringWithFormat:@"%@ --version", toolPath];
    FILE *pipe = popen([command UTF8String], "r");
    if (pipe == NULL) {
        return nil;
    }
    char buffer[256] = {0};
    NSMutableString *output = [NSMutableString string];
    while (fgets(buffer, sizeof(buffer), pipe) != NULL) {
        [output appendString:[NSString stringWithUTF8String:buffer]];
    }
    pclose(pipe);
    return [output stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

@end
