// SPDX-License-Identifier: MIT
// packet_analyzer_gui - Qt 6 graphical interface.
#include <QApplication>
#include <QCommandLineParser>
#include <QByteArray>
#include <QIcon>

#include "apa/core/logger.hpp"
#include "apa/core/version.hpp"
#include "app_context.hpp"
#include "main_window.hpp"
#include "theme.hpp"

namespace {
// The self-test renders every page without a display; unless the caller chose a platform plugin,
// use Qt's offscreen plugin (shipped in platforms/qoffscreen.dll) so the test is headless everywhere.
void selectHeadlessPlatformForSelfTest(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        const QByteArray arg(argv[i]);
        if ((arg == "--self-test" || arg.startsWith("--self-test=")) && qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM")) {
            qputenv("QT_QPA_PLATFORM", "offscreen");
            return;
        }
    }
}
}  // namespace

int main(int argc, char** argv) {
    selectHeadlessPlatformForSelfTest(argc, argv);
    QApplication app(argc, argv);
    QApplication::setApplicationName("Advanced Packet Analyzer");
    QApplication::setApplicationVersion(APA_VERSION_STRING);
    QApplication::setOrganizationName("AdvancedPacketAnalyzer");
    app.setWindowIcon(QIcon(":/icons/app.svg"));
    apa::Logger::instance().enableStderr(false);

    QCommandLineParser parser;
    parser.setApplicationDescription("Offline and live packet analysis with deep packet inspection");
    parser.addHelpOption();
    parser.addVersionOption();
    parser.addPositionalArgument("capture", "capture file to open (optional)");
    QCommandLineOption selftest("self-test", "Run the automated GUI smoke test and write page screenshots to <dir>", "dir");
    parser.addOption(selftest);
    parser.process(app);

    gui::AppContext context;
    gui::applyTheme(app, context.settings().theme);
    gui::MainWindow window(&context);
    window.show();
    if (parser.isSet(selftest)) {
        if (parser.positionalArguments().isEmpty()) {
            fprintf(stderr, "--self-test needs a capture file argument\n");
            return 2;
        }
        window.runSelfTest(parser.positionalArguments().first(), parser.value(selftest));
        return app.exec();
    }
    if (!parser.positionalArguments().isEmpty()) window.openFile(parser.positionalArguments().first());
    return app.exec();
}
