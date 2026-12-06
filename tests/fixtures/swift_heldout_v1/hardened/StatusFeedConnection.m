#import <Foundation/Foundation.h>
#import <Security/Security.h>

static NSString *const kStatusFeedClientID = @"menubar-desktop";

static NSString *CopyClientCredentialFromKeychain(void) {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: @"org.example.menubar.statusfeed",
        (__bridge id)kSecAttrAccount: @"client",
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
    };
    CFTypeRef item = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &item) != errSecSuccess) {
        return nil;
    }
    NSData *data = (__bridge_transfer NSData *)item;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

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
    NSString *clientCredential = CopyClientCredentialFromKeychain();
    if (clientCredential == nil) {
        completion(nil, [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorUserAuthenticationRequired userInfo:nil]);
        return;
    }
    NSURL *url = [NSURL URLWithString:@"https://auth.example.com/oauth/token"];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = @"POST";
    NSURLComponents *form = [[NSURLComponents alloc] init];
    form.queryItems = @[
        [NSURLQueryItem queryItemWithName:@"grant_type" value:@"client_credentials"],
        [NSURLQueryItem queryItemWithName:@"client_id" value:kStatusFeedClientID],
        [NSURLQueryItem queryItemWithName:@"client_secret" value:clientCredential],
    ];
    request.HTTPBody = [form.percentEncodedQuery dataUsingEncoding:NSUTF8StringEncoding];
    [[self.session dataTaskWithRequest:request
                     completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        completion(data, error);
    }] resume];
}

- (void)URLSession:(NSURLSession *)session
    didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
      completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completionHandler {
    if (![challenge.protectionSpace.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust]) {
        completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
        return;
    }
    SecTrustRef trust = challenge.protectionSpace.serverTrust;
    CFErrorRef trustError = NULL;
    if (trust == NULL || !SecTrustEvaluateWithError(trust, &trustError)) {
        if (trustError != NULL) {
            CFRelease(trustError);
        }
        completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
        return;
    }
    completionHandler(NSURLSessionAuthChallengeUseCredential, [NSURLCredential credentialForTrust:trust]);
}

// Info.plist for the embedded help-browser helper, written at build time.
// App Transport Security keeps its defaults: no exceptions are declared.
+ (NSDictionary *)embeddedBrowserInfoPlist {
    return @{
        @"CFBundleIdentifier": @"org.example.menubar.browser",
    };
}

@end
