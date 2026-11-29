use crate::hostwatch::classify;

// Go: TestClassify.
#[test]
fn classifies_processes_by_name_and_java_arguments() {
    let java = "/opt/homebrew/Cellar/openjdk@21/21.0.5/bin/java";
    for (comm, args, want) in [
        (java, "java org.gradle.launcher.daemon.bootstrap.GradleDaemon 9.7.1", "gradle"),
        (java, "java org.jetbrains.kotlin.daemon.KotlinCompileDaemon", "kotlin-daemon"),
        (java, "java org.gradle.wrapper.GradleWrapperMain", "gradle"),
        (java, "java -jar app.jar", "java"),
        ("/usr/bin/xcodebuild", "", "xcodebuild"),
        ("/Applications/My Tools.app/Contents/MacOS/node", "", "node"),
        ("swift-frontend", "", "swift-frontend"),
        ("clang++", "", "clang"),
        ("compile", "", "go"),
        ("gopls", "", "go"),
        ("node", "", "node"),
        ("bun", "", "bun"),
        ("codex", "", "codex"),
        ("claude", "", "claude"),
        ("qemu-system-aarch64", "", "qemu"),
        ("emulator", "", "qemu"),
        ("launchd_sim", "", "simulator"),
        ("bsdtar", "", "bsdtar"),
        ("git", "", "git"),
        ("mdworker_shared", "", "spotlight"),
        ("something", "", "other"),
        ("", "java -jar", "other"),
    ] {
        assert_eq!(classify(comm, args), want, "{comm} {args}");
    }
}
