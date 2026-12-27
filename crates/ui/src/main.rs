//! `snitchhiker-ui`: Snitchhiker's desktop app. It is installed setgid to the client group, which is what lets it
//! connect to the daemon's client socket; see the security documentation.

mod activation;
mod app;
mod backend;
mod background;
mod columns;
mod csv;
mod env;
mod history;
mod instance;
mod menu;
mod model;
mod node;
mod nodes;
mod notify;
mod prefs;
mod remote;
mod session;
mod shell;
mod theme;
mod tray;
mod userfs;
mod views;

use std::path::PathBuf;
use std::process::ExitCode;

use gpui::QuitMode;

use background::Background;

fn main() -> ExitCode {
    // Before anything else: nothing of the session's environment but the display, the bus and the locale.
    if env::needs_scrubbing(std::env::vars_os()) {
        let error = env::reexec_scrubbed();
        let _ = std::io::Write::write_all(
            &mut std::io::stderr(),
            format!("snitchhiker-ui: re-executing with a clean environment: {error}\n").as_bytes(),
        );
        return ExitCode::FAILURE;
    }
    // What the banners would say, for scripts and tests: one line each.
    if std::env::args().nth(1).as_deref() == Some("--session-warnings") {
        let text = session::check()
            .iter()
            .fold(String::new(), |mut text, warning| {
                text.push_str(&warning.line());
                text.push('\n');
                text
            });
        let _ = std::io::Write::write_all(&mut std::io::stdout(), text.as_bytes());
        return ExitCode::SUCCESS;
    }
    let local = backend::Target::Local(PathBuf::from(snitchhiker_client::CLIENT_SOCKET));
    // Before the platform, which takes the token out of the environment for the first window. The platform is made
    // before `claim`, which starts threads: changing the environment isn't safe with those running.
    let token = activation::Token::of_launcher();
    let application = gpui_platform::application();
    // If the app is already running, the running app shows its window and this process ends.
    let Some(instance) = instance::claim(token.as_ref()) else {
        return ExitCode::SUCCESS;
    };
    // The components' icons.
    application
        .with_assets(gpui_kit_assets::AllAssets)
        // The app stays in the tray when its window closes: `background` decides when to quit.
        .with_quit_mode(QuitMode::Explicit)
        .run(move |cx| {
            gpui_component::init(cx);
            views::rules::bind_keys(cx);
            views::ask::bind_keys(cx);
            theme::install(cx);
            let background = Background::start(local, instance.shows.clone(), cx);
            if !Background::open(&background, None, None, cx) {
                let _ = std::io::Write::write_all(
                    &mut std::io::stderr(),
                    b"snitchhiker-ui: the window couldn't be opened\n",
                );
                // `cx.quit()` has no effect before the event loop runs. The exit code reports a failure, so that the
                // systemd service starts the app again.
                std::process::exit(1);
            }
        });
    ExitCode::SUCCESS
}
