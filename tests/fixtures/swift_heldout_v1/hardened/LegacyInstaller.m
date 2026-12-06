#import <Foundation/Foundation.h>

// Copies the bundled command-line tool into place on older macOS releases.
@interface LegacyInstaller : NSObject
- (BOOL)installToolAtPath:(NSString *)sourcePath
            toDestination:(NSString *)destinationPath
                    error:(NSError **)error;
- (NSString *)installedToolVersion:(NSString *)toolPath;
@end

@implementation LegacyInstaller

- (BOOL)installToolAtPath:(NSString *)sourcePath
            toDestination:(NSString *)destinationPath
                    error:(NSError **)error {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *stagingDirectory =
        [NSTemporaryDirectory() stringByAppendingPathComponent:[[NSUUID UUID] UUIDString]];
    if (![fm createDirectoryAtPath:stagingDirectory
       withIntermediateDirectories:NO
                        attributes:@{NSFilePosixPermissions: @(0700)}
                             error:error]) {
        return NO;
    }
    NSString *stagingPath = [stagingDirectory stringByAppendingPathComponent:@"example-tool"];
    if (![fm copyItemAtPath:sourcePath toPath:stagingPath error:error]) {
        return NO;
    }
    if (![fm setAttributes:@{NSFilePosixPermissions: @(0700)} ofItemAtPath:stagingPath error:error]) {
        return NO;
    }
    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/ditto"];
    task.arguments = @[stagingPath, destinationPath];
    if (![task launchAndReturnError:error]) {
        return NO;
    }
    [task waitUntilExit];
    return task.terminationStatus == 0;
}

- (NSString *)installedToolVersion:(NSString *)toolPath {
    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:toolPath];
    task.arguments = @[@"--version"];
    NSPipe *pipe = [NSPipe pipe];
    task.standardOutput = pipe;
    NSError *error = nil;
    if (![task launchAndReturnError:&error]) {
        return nil;
    }
    NSData *data = [pipe.fileHandleForReading readDataToEndOfFile];
    [task waitUntilExit];
    NSString *output = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    return [output stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

@end
