/// The actual busbar binaries the live e2e runs: core's published `busbar` at `.busbar-ref`
/// (`BUSBAR_BIN`) and its `busbar-plugin-pack` (`BUSBAR_PLUGIN_PACK_BIN`), both exported by plugin
/// CI. No test builds core. Either unset is a FAILURE, never a skip.
pub fn build_real_binaries() -> (std::path::PathBuf, std::path::PathBuf) {
    let named = |var: &str| {
        let path = std::path::PathBuf::from(std::env::var_os(var).unwrap_or_else(|| {
            panic!("{var} is unset: plugin CI exports the actual busbar binaries at .busbar-ref")
        }));
        assert!(
            path.is_absolute() && path.is_file(),
            "{var} must name an existing absolute binary"
        );
        path
    };
    (named("BUSBAR_BIN"), named("BUSBAR_PLUGIN_PACK_BIN"))
}
