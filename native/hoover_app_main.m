/*
 * Native macOS launcher, ScreenCaptureKit capture bridge, and Apple Vision OCR daemon.
 *
 * Why this exists:
 *   macOS TCC ties Screen Recording permissions to the responsible signed app bundle.
 *   Running screen capture inside the signed Hoover_AI.app process and serving results
 *   over an owner-only Unix-domain socket (`~/.hoover/state/screen_capture.sock`) allows
 *   companion processes (such as the voice daemon or CLI) to request OCR without spawning
 *   ungranted subprocesses or repeatedly triggering macOS permission dialogs.
 *
 * Environment configuration:
 *   - HOOVER_STATE_DIR:     Directory for Unix socket and diagnostics (default: ~/.hoover/state)
 *   - HOOVER_WORKSPACE_DIR: Path to the Python workspace containing hoover_ui.py
 *   - HOOVER_PYTHON_BIN:    Path to the virtual environment Python executable
 *   - HOOVER_PYTHON_SITE:   Path to the virtual environment site-packages directory
 *   - HOOVER_PYTHON_LIB:    Path to libpython3.x.dylib for in-process embedding
 */

#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <ImageIO/ImageIO.h>
#import <Vision/Vision.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>

#include <dlfcn.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

extern int responsibility_get_pid_responsible_for_pid(pid_t pid);

static NSString *resolveStateDirectory(void) {
    const char *envStateDir = getenv("HOOVER_STATE_DIR");
    if (envStateDir && envStateDir[0] != '\0') {
        return [NSString stringWithUTF8String:envStateDir];
    }
    return [NSHomeDirectory() stringByAppendingPathComponent:@".hoover/state"];
}

static CGImageRef captureMainDisplayViaScreenCaptureKit(CGRect *outDisplayBounds, NSString **outErrorMessage) {
    __block CGImageRef capturedImage = NULL;
    __block CGRect displayBounds = CGDisplayBounds(CGMainDisplayID());
    __block NSString *errorMessage = @"";

    dispatch_semaphore_t completionSemaphore = dispatch_semaphore_create(0);
    [SCShareableContent getShareableContentExcludingDesktopWindows:NO
                                               onScreenWindowsOnly:YES
                                                 completionHandler:^(SCShareableContent *shareableContent, NSError *contentError) {
        if (contentError || !shareableContent || shareableContent.displays.count == 0) {
            errorMessage = contentError ? [contentError localizedDescription] : @"No displays returned by SCShareableContent";
            dispatch_semaphore_signal(completionSemaphore);
            return;
        }

        SCDisplay *mainDisplay = shareableContent.displays.firstObject;
        for (SCDisplay *candidateDisplay in shareableContent.displays) {
            if (candidateDisplay.displayID == CGMainDisplayID()) {
                mainDisplay = candidateDisplay;
                break;
            }
        }

        displayBounds = mainDisplay.frame;
        SCContentFilter *contentFilter = [[SCContentFilter alloc] initWithDisplay:mainDisplay excludingWindows:@[]];
        SCStreamConfiguration *streamConfig = [[SCStreamConfiguration alloc] init];
        streamConfig.width = (size_t)(mainDisplay.width * 2);
        streamConfig.height = (size_t)(mainDisplay.height * 2);
        streamConfig.showsCursor = NO;

        [SCScreenshotManager captureImageWithFilter:contentFilter
                                      configuration:streamConfig
                                  completionHandler:^(CGImageRef screenshotImage, NSError *captureError) {
            if (screenshotImage && !captureError) {
                capturedImage = CGImageRetain(screenshotImage);
            } else if (captureError) {
                errorMessage = [captureError localizedDescription];
            }
            dispatch_semaphore_signal(completionSemaphore);
        }];
    }];

    dispatch_semaphore_wait(completionSemaphore, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8.0 * NSEC_PER_SEC)));
    if (outDisplayBounds) {
        *outDisplayBounds = displayBounds;
    }
    if (outErrorMessage) {
        *outErrorMessage = errorMessage;
    }
    return capturedImage;
}

static NSDictionary *performInProcessCaptureAndOCR(NSString *pngOutputPath, BOOL shouldRunOCR) {
    BOOL hasScreenCaptureGrant = CGPreflightScreenCaptureAccess();
    pid_t processId = getpid();
    pid_t parentProcessId = getppid();
    pid_t responsibleProcessId = responsibility_get_pid_responsible_for_pid(processId);
    NSString *bundleIdentifier = [[NSBundle mainBundle] bundleIdentifier] ?: @"";
    NSString *executablePath = [[NSBundle mainBundle] executablePath] ?: @"";

    CGRect mainDisplayBounds = CGDisplayBounds(CGMainDisplayID());
    NSString *screenCaptureError = @"";
    CGImageRef capturedImage = captureMainDisplayViaScreenCaptureKit(&mainDisplayBounds, &screenCaptureError);

    size_t imageWidth = capturedImage ? CGImageGetWidth(capturedImage) : 0;
    size_t imageHeight = capturedImage ? CGImageGetHeight(capturedImage) : 0;
    BOOL savedPng = NO;

    if (capturedImage && pngOutputPath.length > 0) {
        NSURL *outputURL = [NSURL fileURLWithPath:pngOutputPath];
        CGImageDestinationRef pngDestination = CGImageDestinationCreateWithURL(
            (__bridge CFURLRef)outputURL,
            (__bridge CFStringRef)@"public.png",
            1,
            NULL
        );
        if (pngDestination) {
            CGImageDestinationAddImage(pngDestination, capturedImage, NULL);
            savedPng = CGImageDestinationFinalize(pngDestination);
            CFRelease(pngDestination);
        }
    }

    NSMutableArray *recognizedItems = [NSMutableArray array];
    if (capturedImage && shouldRunOCR && imageWidth > 0 && imageHeight > 0) {
        VNRecognizeTextRequest *textRequest = [[VNRecognizeTextRequest alloc] init];
        textRequest.recognitionLevel = VNRequestTextRecognitionLevelAccurate;
        textRequest.usesLanguageCorrection = YES;
        textRequest.recognitionLanguages = @[@"en-US", @"uk-UA"];

        VNImageRequestHandler *requestHandler = [[VNImageRequestHandler alloc] initWithCGImage:capturedImage options:@{}];
        NSError *visionError = nil;
        [requestHandler performRequests:@[textRequest] error:&visionError];

        if (!visionError) {
            CGFloat displayWidth = mainDisplayBounds.size.width > 0 ? mainDisplayBounds.size.width : (CGFloat)imageWidth;
            CGFloat displayHeight = mainDisplayBounds.size.height > 0 ? mainDisplayBounds.size.height : (CGFloat)imageHeight;

            for (VNRecognizedTextObservation *observation in textRequest.results) {
                VNRecognizedText *topCandidate = [[observation topCandidates:1] firstObject];
                if (!topCandidate || topCandidate.string.length == 0) {
                    continue;
                }
                // Convert Vision's bottom-left normalized coordinates into top-left display points.
                CGRect normalizedBox = observation.boundingBox;
                CGFloat boxX = mainDisplayBounds.origin.x + normalizedBox.origin.x * displayWidth;
                CGFloat boxY = mainDisplayBounds.origin.y + (1.0 - normalizedBox.origin.y - normalizedBox.size.height) * displayHeight;
                CGFloat boxWidth = normalizedBox.size.width * displayWidth;
                CGFloat boxHeight = normalizedBox.size.height * displayHeight;

                [recognizedItems addObject:@{
                    @"title": topCandidate.string,
                    @"role": @"OCRText",
                    @"confidence": @(topCandidate.confidence),
                    @"bbox": @{
                        @"x": @(boxX),
                        @"y": @(boxY),
                        @"width": @(boxWidth),
                        @"height": @(boxHeight)
                    }
                }];
            }
        }
    }

    if (capturedImage) {
        CFRelease(capturedImage);
    }

    return @{
        @"ok": @(imageWidth > 0 && imageHeight > 0),
        @"preflight": @(hasScreenCaptureGrant),
        @"sck_error": screenCaptureError ?: @"",
        @"pid": @(processId),
        @"ppid": @(parentProcessId),
        @"responsible_pid": @(responsibleProcessId),
        @"bundle_id": bundleIdentifier,
        @"executable_path": executablePath,
        @"width": @(imageWidth),
        @"height": @(imageHeight),
        @"saved_png": @(savedPng),
        @"png_path": pngOutputPath ?: @"",
        @"ocr_count": @(recognizedItems.count),
        @"ocr_items": recognizedItems
    };
}

static void *captureSocketServerThread(void *unusedArg) {
    (void)unusedArg;
    @autoreleasepool {
        NSString *stateDirectory = resolveStateDirectory();
        [[NSFileManager defaultManager] createDirectoryAtPath:stateDirectory
                                  withIntermediateDirectories:YES
                                                   attributes:@{NSFilePosixPermissions: @(0700)}
                                                        error:nil];
        NSString *socketPath = [stateDirectory stringByAppendingPathComponent:@"screen_capture.sock"];
        unlink([socketPath UTF8String]);

        int serverSocket = socket(AF_UNIX, SOCK_STREAM, 0);
        if (serverSocket < 0) {
            return NULL;
        }

        struct sockaddr_un socketAddress;
        memset(&socketAddress, 0, sizeof(socketAddress));
        socketAddress.sun_family = AF_UNIX;
        strncpy(socketAddress.sun_path, [socketPath UTF8String], sizeof(socketAddress.sun_path) - 1);

        if (bind(serverSocket, (struct sockaddr *)&socketAddress, sizeof(socketAddress)) < 0) {
            close(serverSocket);
            return NULL;
        }
        chmod([socketPath UTF8String], 0600);
        listen(serverSocket, 8);

        while (1) {
            int clientSocket = accept(serverSocket, NULL, NULL);
            if (clientSocket < 0) {
                continue;
            }
            @autoreleasepool {
                char requestBuffer[1024] = {0};
                ssize_t bytesRead = read(clientSocket, requestBuffer, sizeof(requestBuffer) - 1);
                NSString *requestText = bytesRead > 0 ? [NSString stringWithUTF8String:requestBuffer] : @"";
                BOOL shouldRunOCR = ([requestText rangeOfString:@"\"ocr\":false"].location == NSNotFound);
                NSString *pngPath = [stateDirectory stringByAppendingPathComponent:@"latest_screen_capture.png"];
                NSDictionary *result = performInProcessCaptureAndOCR(pngPath, shouldRunOCR);
                NSData *jsonPayload = [NSJSONSerialization dataWithJSONObject:result options:0 error:nil];
                if (jsonPayload) {
                    write(clientSocket, jsonPayload.bytes, jsonPayload.length);
                }
                close(clientSocket);
            }
        }
    }
    return NULL;
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
        NSString *stateDirectory = resolveStateDirectory();
        [[NSFileManager defaultManager] createDirectoryAtPath:stateDirectory
                                  withIntermediateDirectories:YES
                                                   attributes:@{NSFilePosixPermissions: @(0700)}
                                                        error:nil];

        // One-shot CLI capture mode used when the desktop window is closed.
        for (int index = 1; index < argc; index++) {
            if (strcmp(argv[index], "--capture-ocr") == 0) {
                NSString *pngPath = (index + 1 < argc)
                    ? [NSString stringWithUTF8String:argv[index + 1]]
                    : [stateDirectory stringByAppendingPathComponent:@"live_capture.png"];
                NSString *jsonPath = (index + 2 < argc)
                    ? [NSString stringWithUTF8String:argv[index + 2]]
                    : [stateDirectory stringByAppendingPathComponent:@"live_capture.json"];

                NSDictionary *result = performInProcessCaptureAndOCR(pngPath, YES);
                NSData *jsonPayload = [NSJSONSerialization dataWithJSONObject:result options:NSJSONWritingPrettyPrinted error:nil];
                if (jsonPayload) {
                    [jsonPayload writeToFile:jsonPath atomically:YES];
                    fwrite(jsonPayload.bytes, 1, jsonPayload.length, stdout);
                    printf("\n");
                }
                return [result[@"ok"] boolValue] ? 0 : 1;
            }
        }

        // Start the owner-only Unix-domain capture socket server inside the signed app process.
        pthread_t serverThread;
        pthread_create(&serverThread, NULL, captureSocketServerThread, NULL);
        pthread_detach(serverThread);

        const char *workspaceEnv = getenv("HOOVER_WORKSPACE_DIR");
        NSString *workspaceDirectory = workspaceEnv && workspaceEnv[0] != '\0'
            ? [NSString stringWithUTF8String:workspaceEnv]
            : [NSHomeDirectory() stringByAppendingPathComponent:@"Hoover_AI"];

        const char *pythonLibEnv = getenv("HOOVER_PYTHON_LIB");
        if (!pythonLibEnv || pythonLibEnv[0] == '\0') {
            fprintf(stderr, "HOOVER_PYTHON_LIB is not configured; exiting launcher.\n");
            return 1;
        }

        setenv("HOOVER_IN_APP_PROCESS", "1", 1);
        chdir([workspaceDirectory UTF8String]);

        void *pythonLibrary = dlopen(pythonLibEnv, RTLD_LAZY | RTLD_GLOBAL);
        if (pythonLibrary) {
            typedef int (*PyBytesMainFunc)(int, char **);
            PyBytesMainFunc pyBytesMain = (PyBytesMainFunc)dlsym(pythonLibrary, "Py_BytesMain");
            if (pyBytesMain) {
                NSString *entryScript = [workspaceDirectory stringByAppendingPathComponent:@"hoover_ui.py"];
                char *pythonArgv[] = {
                    argv[0],
                    (char *)[entryScript UTF8String],
                    NULL
                };
                return pyBytesMain(2, pythonArgv);
            }
        }
        return 0;
    }
}
