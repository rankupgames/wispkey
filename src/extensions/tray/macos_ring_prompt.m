#import <AppKit/AppKit.h>
#include <stdbool.h>
#include <stdint.h>

typedef void (*PasswordReceiver)(void *, const uint8_t *, size_t);

// The field and its contents belong to AppKit. Only the selected prompt
// receives input, and switching methods discards everything typed so far.
static int32_t confirm(NSAlert *alert, NSString *action, NSString *label,
                       bool offerMaster, void *context, PasswordReceiver receive) {
    [alert addButtonWithTitle:action];
    [alert addButtonWithTitle:@"Cancel"];
    if (offerMaster) [alert addButtonWithTitle:@"Use master password"];
    NSSecureTextField *field = nil;
    if (label) {
        field = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0, 0, 280, 24)];
        field.placeholderString = label;
        field.accessibilityLabel = label;
        alert.accessoryView = field;
        alert.window.initialFirstResponder = field;
    }
    @try {
        NSModalResponse response = [alert runModal];
        if (offerMaster && response == NSAlertThirdButtonReturn) return 2;
        if (response != NSAlertFirstButtonReturn) return 0;
        if (field) {
            if (![alert.window makeFirstResponder:nil]) return -1;
            NSString *password = field.stringValue;
            receive(context, (const uint8_t *)password.UTF8String,
                    [password lengthOfBytesUsingEncoding:NSUTF8StringEncoding]);
        }
        return 1;
    } @finally {
        field.stringValue = @"";
    }
}

int32_t wispkey_confirm_access_ring(const char *text, bool needs_password,
                                    void *context, PasswordReceiver receive) {
    if (!NSThread.isMainThread) return -1;
    @autoreleasepool {
        @try {
            NSString *review = [NSString stringWithUTF8String:text];
            if (!review) return -1;
            NSAlert *alert = [[NSAlert alloc] init];
            alert.messageText = @"Change Access Ring";
            alert.informativeText = review;
            return confirm(alert, @"Change Ring", needs_password ? @"Vault master password" : nil,
                           false, context, receive);
        } @catch (NSException *exception) {
            return -1;
        }
    }
}

// Matches the Rust Method enum. These values never come from the webview.
typedef NS_ENUM(int32_t, OwnerMethod) { TouchID, Passphrase, MasterPassword };

// LocalAuthentication can reply just before macOS returns focus. Allow the
// modal loop to finish that transition without activating a background app.
static bool trayActive(void) {
    if (!NSThread.isMainThread) return false;
    NSTimeInterval end = NSProcessInfo.processInfo.systemUptime + 0.3;
    while (!NSApp.isActive && NSProcessInfo.processInfo.systemUptime < end) {
        if (![NSRunLoop.mainRunLoop runMode:NSModalPanelRunLoopMode
                                 beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.02]]) break;
    }
    return NSApp.isActive;
}

int32_t wispkey_confirm_critical(const char *text, bool copy, OwnerMethod method,
                                 void *context, PasswordReceiver receive) {
    if (!trayActive()) return -1;
    @autoreleasepool {
        @try {
            NSString *target = [NSString stringWithUTF8String:text];
            if (!target) return -1;
            NSString *detail = copy
                ? @"Other apps can read the clipboard. WispKey clears this copy after 20 seconds."
                : @"Only this window will show the value. It closes after 20 seconds.";
            NSAlert *alert = [[NSAlert alloc] init];
            alert.messageText = copy ? @"Copy critical credential?" : @"Reveal critical credential?";
            NSString *action = copy ? @"Copy" : @"Reveal";
            alert.informativeText = [NSString stringWithFormat:@"%@ the %@.\n\n%@", action, target, detail];
            switch (method) {
                case TouchID: return confirm(alert, @"Use Touch ID", nil, false, context, receive);
                case Passphrase: return confirm(alert, action, @"Approval passphrase", true, context, receive);
                case MasterPassword: return confirm(alert, action, @"Vault master password", false, context, receive);
            }
            return -1;
        } @catch (NSException *exception) {
            return -1;
        }
    }
}

typedef bool (*CurrentSession)(const uint8_t *, size_t);
static NSInteger criticalChange = -1;
static NSTimer *clipboardTimer;

// Never inspect clipboard contents, and never erase a subsequent copy.
bool wispkey_critical_clipboard(bool clear) {
    if (!NSThread.isMainThread || criticalChange < 0) return false;
    @try {
        NSPasteboard *board = NSPasteboard.generalPasteboard;
        BOOL owns = board.changeCount == criticalChange;
        if (!owns || clear) {
            if (owns) [board clearContents];
            criticalChange = -1;
            [clipboardTimer invalidate];
            clipboardTimer = nil;
        }
        return owns;
    } @catch (NSException *exception) {
        // Refuse clipboard import if ownership is uncertain.
        return true;
    }
}

static void schedule(NSTimer *timer) {
    [NSRunLoop.mainRunLoop addTimer:timer forMode:NSRunLoopCommonModes];
    [NSRunLoop.mainRunLoop addTimer:timer forMode:NSModalPanelRunLoopMode];
}

bool wispkey_present_critical(const uint8_t *bytes, size_t length, bool copy,
                              const uint8_t *revision, size_t size, CurrentSession current) {
    if (!trayActive() || !length || !current(revision, size)) return false;
    @autoreleasepool {
        NSTimer *revealTimer = nil;
        NSTextView *field = nil;
        @try {
            NSString *value = [[NSString alloc] initWithBytes:bytes length:length encoding:NSUTF8StringEncoding];
            if (!value.length) return false;
            NSData *session = [NSData dataWithBytes:revision length:size];
            NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:20];
            NSTimeInterval end = NSProcessInfo.processInfo.systemUptime + 20;
            BOOL (^valid)(void) = ^BOOL{
                return deadline.timeIntervalSinceNow > 0 && NSProcessInfo.processInfo.systemUptime < end
                    && current(session.bytes, session.length);
            };
            if (copy) {
                NSPasteboardItem *item = [[NSPasteboardItem alloc] init];
                if (![item setString:value forType:NSPasteboardTypeString] ||
                    ![item setData:NSData.data forType:@"org.nspasteboard.ConcealedType"] ||
                    ![item setData:NSData.data forType:@"org.nspasteboard.TransientType"]) return false;
                NSPasteboard *board = NSPasteboard.generalPasteboard;
                [clipboardTimer invalidate];
                [board prepareForNewContentsWithOptions:NSPasteboardContentsCurrentHostOnly];
                if (![board writeObjects:@[item]]) return false;
                criticalChange = board.changeCount;
                clipboardTimer = [NSTimer timerWithTimeInterval:0.25 repeats:YES block:^(NSTimer *timer) {
                    if (timer == clipboardTimer) wispkey_critical_clipboard(!valid());
                }];
                schedule(clipboardTimer);
                return true;
            }
            NSAlert *alert = [[NSAlert alloc] init];
            alert.messageText = @"Critical credential";
            [alert addButtonWithTitle:@"Hide"];
            NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(0, 0, 360, 100)];
            scroll.hasVerticalScroller = YES;
            field = [[NSTextView alloc] initWithFrame:scroll.contentView.bounds];
            field.editable = NO;
            field.selectable = NO;
            field.richText = NO;
            field.allowsUndo = NO;
            field.font = [NSFont monospacedSystemFontOfSize:14 weight:NSFontWeightRegular];
            field.string = value;
            scroll.documentView = field;
            alert.accessoryView = scroll;
            NSWindow *window = alert.window;
            revealTimer = [NSTimer timerWithTimeInterval:0.25 repeats:YES block:^(NSTimer *timer) {
                if (!window.isKeyWindow || !NSApp.isActive || !valid()) {
                    [timer invalidate];
                    if (NSApp.modalWindow == window) [NSApp abortModal];
                    [window orderOut:nil];
                }
            }];
            schedule(revealTimer);
            [alert runModal];
            return true;
        } @catch (NSException *exception) {
            if (copy) wispkey_critical_clipboard(true);
            return false;
        } @finally {
            [revealTimer invalidate];
            field.string = @"";
        }
    }
}
