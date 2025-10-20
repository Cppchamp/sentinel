#[cfg(all(target_os = "windows", test))]
mod win64_tests {
    use rstest::{fixture, rstest};
    use sentinel::win64::service::test_helpers::ServerContext;
    use sentinel_common::request::Request;
    use sentinel_common::response::Response;
    use std::sync::Once;

    const TEST_PIPE_NAME: &'static str = r"\\.\pipe\sentinel_test";
    static INIT: Once = Once::new();

    /// Setup function that is only run once, even if called multiple times.
    fn setup() {
        INIT.call_once(|| {
            tracing_subscriber::fmt().with_test_writer().init();
        });
    }
    #[fixture]
    fn spawn_test_server() -> ServerContext {
        let pipe_name = format!("{}-{}", TEST_PIPE_NAME, uuid::Uuid::new_v4());
        let server = ServerContext::new(pipe_name.as_str());

        // skip the database initialization messages. They
        // shouldn't be particularly interesting.
        setup();
        server
    }
    // ================================TESTS================================
    #[rstest]
    fn create_server_test(spawn_test_server: ServerContext) {
        spawn_test_server.shutdown_ok()
    }

    #[rstest]
    #[tokio::test]
    async fn connect_test(spawn_test_server: ServerContext) {
        let mut client = spawn_test_server.new_client();
        client.write(Request::Ping).await;
        match client.read_response().await {
            Response::Pong => {}
            _ => {
                panic!("Expected Pong response from server.")
            }
        }
        spawn_test_server.shutdown_ok();
    }
    // ================================TESTS================================
}
