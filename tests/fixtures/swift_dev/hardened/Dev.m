#import <Foundation/Foundation.h>
void runIt(NSString *arg) {
    NSTask *t = [[NSTask alloc] init];
    [t setLaunchPath:@"/usr/bin/plutil"];
    [t setArguments:@[@"-lint", arg]];
    [t launch];
    NSString *p = [NSTemporaryDirectory() stringByAppendingPathComponent:[[NSUUID UUID] UUIDString]];
    [[NSUserDefaults standardUserDefaults] setBool:YES forKey:@"onboardingDone"];
    NSLog(@"%@", p);
}
