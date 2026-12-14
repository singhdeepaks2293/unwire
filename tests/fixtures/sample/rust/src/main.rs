fn dispatch(method: &str) {
    match method {
        "auth.login" => login(),
        "users.list" => list_users(),
        _ => {}
    }
}
fn login() { let _ = "SELECT * FROM users WHERE id = ?"; let _ = std::env::var("DATA_DIR"); }
fn list_users() {}
fn main() { dispatch("auth.login"); }
