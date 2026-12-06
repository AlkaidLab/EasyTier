use once_cell::sync::Lazy;

static LOGGER_INIT: Lazy<()> = Lazy::new(|| {
    // A logger may already be installed; disable the global log facade first.
    log::set_max_level(log::LevelFilter::Off);
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log::LevelFilter::Off)
            .with_tag("EasyTier-JNI"),
    );
});

pub(crate) fn init() {
    Lazy::force(&LOGGER_INIT);
}
