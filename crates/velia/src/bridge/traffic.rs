//! `Traffic`: volume and speed of the tunnel for QML. It reads the counters
//! only when `sample()` is called, by a QML `Timer` that runs only while
//! connected and shown; Rust never samples by itself.

use std::path::Path;
use std::pin::Pin;
use std::time::Instant;

use cxx_qt::CxxQtType;
use cxx_qt_lib::{QList, QPointF};

use super::core;
use crate::traffic::{Speedometer, read_counters};

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qlist.h");
        type QList_QPointF = cxx_qt_lib::QList<cxx_qt_lib::QPointF>;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(f64, rx_bytes, cxx_name = "rxBytes", READ, NOTIFY = sampled)]
        #[qproperty(f64, tx_bytes, cxx_name = "txBytes", READ, NOTIFY = sampled)]
        #[qproperty(f64, rx_speed, cxx_name = "rxSpeed", READ, NOTIFY = sampled)]
        #[qproperty(f64, tx_speed, cxx_name = "txSpeed", READ, NOTIFY = sampled)]
        #[qproperty(QList_QPointF, history, READ, NOTIFY = sampled)]
        type Traffic = super::TrafficRust;

        #[qsignal]
        fn sampled(self: Pin<&mut Traffic>);

        /// Reads the counters of the tunnel's interface once.
        #[qinvokable]
        fn sample(self: Pin<&mut Traffic>);
    }
}

#[derive(Default)]
pub struct TrafficRust {
    rx_bytes: f64,
    tx_bytes: f64,
    rx_speed: f64,
    tx_speed: f64,
    /// x: rx speed, y: tx speed, oldest first.
    history: QList<QPointF>,
    meter: Speedometer,
    /// The interface the meter follows; another one starts over.
    interface: Option<String>,
}

impl qobject::Traffic {
    pub fn sample(mut self: Pin<&mut Self>) {
        let interface = core().snapshot().connection.interface;
        if interface != self.interface {
            let mut rust = self.as_mut().rust_mut();
            rust.meter = Speedometer::default();
            rust.interface = interface.clone();
        }
        let counters = interface
            .as_deref()
            .and_then(|name| read_counters(Path::new("/sys/class/net"), name).ok());
        {
            let mut rust = self.as_mut().rust_mut();
            match counters {
                Some((rx, tx)) => {
                    rust.meter.push(rx, tx, Instant::now());
                    rust.rx_bytes = rx as f64;
                    rust.tx_bytes = tx as f64;
                }
                None => {
                    rust.meter = Speedometer::default();
                    rust.rx_bytes = 0.0;
                    rust.tx_bytes = 0.0;
                }
            }
            let (rx, tx) = rust.meter.speeds();
            rust.rx_speed = rx;
            rust.tx_speed = tx;
            let mut history = QList::<QPointF>::default();
            for (rx, tx) in rust.meter.history() {
                history.append(QPointF::new(rx, tx));
            }
            rust.history = history;
        }
        self.sampled();
    }
}
