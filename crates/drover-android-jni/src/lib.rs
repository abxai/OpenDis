#[cfg(unix)]
mod engine;
#[cfg(unix)]
mod tcp_proxy;
#[cfg(any(unix, test))]
mod tcp_smol;
#[cfg(unix)]
mod udp_nat;

#[cfg(unix)]
pub use android_jni::*;

#[cfg(unix)]
mod android_jni {
    use crate::{engine, STATS_REF};
    use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JValue};
    use jni::sys::{jboolean, jint, jlong, jlongArray, JNI_FALSE, JNI_TRUE};
    use jni::{JNIEnv, JavaVM};
    use std::os::unix::io::RawFd;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};

    pub struct Stats {
        pub udp_packets: AtomicU64,
        pub udp_desyncs: AtomicU64,
        pub tcp_connections: AtomicU64,
        pub active_udp_flows: AtomicU64,
    }

    impl Stats {
        pub const fn new() -> Self {
            Self {
                udp_packets: AtomicU64::new(0),
                udp_desyncs: AtomicU64::new(0),
                tcp_connections: AtomicU64::new(0),
                active_udp_flows: AtomicU64::new(0),
            }
        }

        pub fn reset(&self) {
            self.udp_packets.store(0, Ordering::Relaxed);
            self.udp_desyncs.store(0, Ordering::Relaxed);
            self.tcp_connections.store(0, Ordering::Relaxed);
            self.active_udp_flows.store(0, Ordering::Relaxed);
        }
    }

    static RUNNING: AtomicBool = AtomicBool::new(false);
    static ENGINE_HANDLE: OnceLock<Mutex<Option<engine::EngineHandle>>> = OnceLock::new();

    fn engine_slot() -> &'static Mutex<Option<engine::EngineHandle>> {
        ENGINE_HANDLE.get_or_init(|| Mutex::new(None))
    }

    #[derive(Clone)]
    pub struct ProtectCallback {
        vm: Arc<JavaVM>,
        vpn_service: Arc<GlobalRef>,
    }

    impl ProtectCallback {
        pub fn protect(&self, fd: RawFd) -> bool {
            let Ok(mut env) = self.vm.attach_current_thread() else {
                return false;
            };
            let res = env.call_method(
                self.vpn_service.as_obj(),
                "protect",
                "(I)Z",
                &[JValue::Int(fd as jint)],
            );
            match res {
                Ok(val) => val.z().unwrap_or(false),
                Err(e) => {
                    log::error!("VpnService.protect({fd}) failed: {e}");
                    let _ = env.exception_clear();
                    false
                }
            }
        }
    }

    fn init_logger() {
        #[cfg(target_os = "android")]
        {
            android_logger::init_once(
                android_logger::Config::default()
                    .with_max_level(log::LevelFilter::Info)
                    .with_tag("DroverDirect"),
            );
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_drover_direct_NativeBridge_nativeStart(
        env: JNIEnv,
        _class: JClass,
        tun_fd: jint,
        vpn_service: JObject,
        custom_decoy: JByteArray,
    ) -> jboolean {
        init_logger();

        if tun_fd < 0 {
            log::error!("Invalid TUN fd: {tun_fd}");
            return JNI_FALSE;
        }

        let Ok(vm) = env.get_java_vm() else {
            log::error!("Failed to get JavaVM");
            return JNI_FALSE;
        };
        let Ok(service_ref) = env.new_global_ref(vpn_service) else {
            log::error!("Failed to create global ref for VpnService");
            return JNI_FALSE;
        };

        let custom_bytes: Option<Vec<u8>> = if custom_decoy.is_null() {
            None
        } else {
            env.convert_byte_array(custom_decoy)
                .ok()
                .filter(|v| !v.is_empty())
        };

        let protect = ProtectCallback {
            vm: Arc::new(vm),
            vpn_service: Arc::new(service_ref),
        };

        if let Ok(mut slot) = engine_slot().lock() {
            if let Some(prev) = slot.take() {
                prev.stop();
            }
            STATS_REF.reset();
            match engine::EngineHandle::start(tun_fd as RawFd, protect, custom_bytes) {
                Ok(handle) => {
                    *slot = Some(handle);
                    RUNNING.store(true, Ordering::Release);
                    log::info!("Drover Direct engine started on tun_fd={tun_fd}");
                    JNI_TRUE
                }
                Err(e) => {
                    log::error!("Failed to start engine: {e}");
                    RUNNING.store(false, Ordering::Release);
                    unsafe {
                        libc::close(tun_fd as RawFd);
                    }
                    JNI_FALSE
                }
            }
        } else {
            JNI_FALSE
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_drover_direct_NativeBridge_nativeStop(
        _env: JNIEnv,
        _class: JClass,
    ) {
        RUNNING.store(false, Ordering::Release);
        if let Ok(mut slot) = engine_slot().lock() {
            if let Some(handle) = slot.take() {
                handle.stop();
            }
        }
        log::info!("Drover Direct engine stopped");
    }

    #[no_mangle]
    pub extern "system" fn Java_com_drover_direct_NativeBridge_nativeGetStats(
        env: JNIEnv,
        _class: JClass,
    ) -> jlongArray {
        let values: [jlong; 4] = [
            STATS_REF.udp_packets.load(Ordering::Relaxed) as jlong,
            STATS_REF.udp_desyncs.load(Ordering::Relaxed) as jlong,
            STATS_REF.tcp_connections.load(Ordering::Relaxed) as jlong,
            STATS_REF.active_udp_flows.load(Ordering::Relaxed) as jlong,
        ];
        match env.new_long_array(4) {
            Ok(arr) => {
                let _ = env.set_long_array_region(&arr, 0, &values);
                arr.into_raw()
            }
            Err(_) => std::ptr::null_mut(),
        }
    }
}

#[cfg(unix)]
pub(crate) static STATS_REF: android_jni::Stats = android_jni::Stats::new();
#[cfg(unix)]
pub(crate) use STATS_REF as STATS;
