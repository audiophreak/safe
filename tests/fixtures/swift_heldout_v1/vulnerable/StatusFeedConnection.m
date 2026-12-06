#import <Foundation/Foundation.h>

static NSString *const kStatusFeedClientID = @"menubar-desktop";
static NSString *const kStatusFeedClientSecret = @"example-not-a-real-secret-5678";

// Token exchange and polling for the status feed (Objective-C networking layer).
@interface StatusFeedConnection : NSObject <NSURLSessionDelegate>
@property (nonatomic, strong) NSURLSession *session;
- (void)requestAccessTokenWithCompletion:(void (^)(NSData *data, NSError *error))completion;
+ (NSDictionary *)embeddedBrowserInfoPlist;
@end

@implementation StatusFeedConnection

- (instancetype)init {
    if ((self = [super init])) {
        NSURLSessionConfiguration *config = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        _session = [NSURLSession sessionWithConfiguration:config delegate:self delegateQueue:nil];
    }
    return self;
}

- (void)requestAccessTokenWithCompletion:(void (^)(NSData *data, NSError *error))completion {
    NSURL *url = [NSURL URLWithString:@"https://auth.example.com/oauth/token"];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = @"POST";
    NSString *body = [NSString stringWithFormat:@"grant_type=client_credentials&client_id=%@&client_secret=%@",
                      kStatusFeedClientID, kStatusFeedClientSecret];
    request.HTTPBody = [body dataUsingEncoding:NSUTF8StringEncoding];
    [[self.session dataTaskWithRequest:request
                     completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        completion(data, error);
    }] resume];
}

- (void)URLSession:(NSURLSession *)session
    didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
      completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completionHandler {
    if ([challenge.protectionSpace.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust]) {
        NSURLCredential *credential = [NSURLCredential credentialForTrust:challenge.protectionSpace.serverTrust];
        completionHandler(NSURLSessionAuthChallengeUseCredential, credential);
        return;
    }
    completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
}

// Info.plist for the embedded help-browser helper, written at build time.
+ (NSDictionary *)embeddedBrowserInfoPlist {
    return @{
        @"CFBundleIdentifier": @"org.example.menubar.browser",
        @"NSAppTransportSecurity": @{@"NSAllowsArbitraryLoads": @YES},
    };
}

@end
