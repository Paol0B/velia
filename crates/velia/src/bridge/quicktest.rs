//! The Qt Quick Test runner of `cpp/quicktest.cpp` (feature `qml-tests`).

#[cxx_qt::bridge]
pub(crate) mod ffi {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;

        include!("cxx-qt-lib/qstringlist.h");
        type QStringList = cxx_qt_lib::QStringList;
        include!(<QtCore/QObject>);
        type QObject = cxx_qt::QObject;

        include!("velia/cpp/quicktest.h");
        /// The running timers and endless animations under `root`.
        unsafe fn velia_running_at_rest(root: *mut QObject) -> QStringList;
        /// Runs the `tst_*.qml` files of `source_dir`; a QML warning fails
        /// the run.
        unsafe fn velia_run_quick_tests(
            argc: i32,
            argv: *mut *mut c_char,
            source_dir: &QString,
        ) -> i32;
    }
}
