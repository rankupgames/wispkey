#import <AppKit/AppKit.h>
#include <stdbool.h>
#include <stdint.h>

typedef void (*PasswordReceiver)(void *, const uint8_t *, size_t);

int32_t wispkey_confirm_access_ring(const char *text, bool needs_password,
                                    void *context, PasswordReceiver receive_password) {
    if (!NSThread.isMainThread) {
        return -1;
    }
    @autoreleasepool {
        NSString *review = [NSString stringWithUTF8String:text];
        if (review == nil) {
            return -1;
        }
        NSAlert *alert = [[NSAlert alloc] init];
        alert.messageText = @"Change Access Ring";
        alert.informativeText = review;
        [alert addButtonWithTitle:@"Change Ring"];
        [alert addButtonWithTitle:@"Cancel"];

        NSSecureTextField *field = nil;
        if (needs_password) {
            field = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0, 0, 280, 24)];
            field.placeholderString = @"Vault master password";
            field.accessibilityLabel = @"Vault master password";
            alert.accessoryView = field;
            alert.window.initialFirstResponder = field;
        }
        BOOL approved = [alert runModal] == NSAlertFirstButtonReturn;
        if (field != nil) {
            // Commit the field editor before reading the control's value.
            BOOL editingEnded = [alert.window makeFirstResponder:nil];
            if (approved && editingEnded) {
                NSString *password = field.stringValue;
                receive_password(context, (const uint8_t *)password.UTF8String,
                                 [password lengthOfBytesUsingEncoding:NSUTF8StringEncoding]);
            }
            field.stringValue = @"";
        }
        return approved ? 1 : 0;
    }
}
