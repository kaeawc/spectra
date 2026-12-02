//! The trivial launch daemon the VM suite (`tests/launchd_vm.rs`) installs inside the disposable
//! Tart VM: it does nothing until launchd stops it. Built by scripts/helper-vm-test.sh.

fn main() {
    loop {
        std::thread::park();
    }
}
