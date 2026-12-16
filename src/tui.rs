//! The screen of `tunnel` in a terminal: what is on and since when, the speed each way, the connections, the server
//! and the last log lines, refreshed every second; a key turns the tunnel on or off.
//!
//! A key runs the same command a person would type (`tunnel dpi`, …) with the screen put aside, so that sudo or
//! Windows' prompt can ask; what the command answers is shown at the bottom when the screen comes back.

use crate::state::{self, Mode, ServerSettings};
use crate::stats::{self, Counts};
use crate::system::{self, Service};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Paragraph, Wrap};
use std::io;
use std::time::{Duration, Instant, SystemTime};

/// What the screen shows, gathered once a second.
pub struct View {
    pub version: &'static str,
    pub client: Option<Client>,
    pub server: Option<Option<Counts>>,
    pub log: Vec<String>,
    pub said: String,
}

pub struct Client {
    pub mode: Mode,
    /// Where `on` goes, `host:port`.
    pub through: Option<String>,
    pub since: Option<Duration>,
    pub counts: Option<Counts>,
    /// Bytes a second, down and up.
    pub speed: (u64, u64),
}

struct Watch {
    last: Option<(Counts, Instant)>,
}

impl Watch {
    fn look(&mut self, said: &str) -> View {
        let client = system::running(Service::Client).then(|| {
            let counts = stats::read(Service::Client);
            let now = Instant::now();
            let speed = match (counts, self.last) {
                (Some(c), Some((before, at))) => {
                    let seconds = now.duration_since(at).as_secs_f64().max(0.1);
                    ((c.down.saturating_sub(before.down) as f64 / seconds) as u64, (c.up.saturating_sub(before.up) as f64 / seconds) as u64)
                }
                _ => (0, 0),
            };
            self.last = counts.map(|c| (c, now));
            Client {
                mode: state::mode().unwrap_or(Mode::Dpi),
                through: state::link().map(|l| l.place()),
                since: state::ready_since().and_then(|t| SystemTime::now().duration_since(t).ok()),
                counts,
                speed,
            }
        });
        if client.is_none() {
            self.last = None;
        }
        let server = system::running(Service::Server).then(|| stats::read(Service::Server));
        let log = crate::log::tail(&system::log_path(Service::Client), 6).lines().map(|l| l.to_string()).collect();
        View { version: env!("CARGO_PKG_VERSION"), client, server, log, said: said.to_string() }
    }
}

fn duration(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m {}s", s / 60, s % 60),
        _ => format!("{}h {}m", s / 3600, s % 3600 / 60),
    }
}

/// Draws the screen.
pub fn draw(frame: &mut Frame, view: &View) {
    let on = Style::new().fg(Color::Green).add_modifier(Modifier::BOLD);
    let off = Style::new().fg(Color::DarkGray).add_modifier(Modifier::BOLD);
    let dim = Style::new().fg(Color::DarkGray);
    let mut lines = vec![Line::default()];
    match &view.client {
        Some(client) => {
            let (word, what) = match client.mode {
                Mode::Dpi => ("● dpi", "past the filter, over this computer's own connection".to_string()),
                Mode::On => ("● on", format!("through {}", client.through.as_deref().unwrap_or("the server"))),
            };
            lines.push(Line::from(vec![Span::styled(format!("  {word}"), on), Span::raw(format!("   {what}"))]));
            if let Some(since) = client.since {
                lines.push(Line::from(Span::styled(format!("  on for {}", duration(since)), dim)));
            }
            lines.push(Line::default());
            lines.push(Line::from(vec![
                Span::raw("  ↓ "),
                Span::styled(format!("{}/s", stats::bytes(client.speed.0)), Style::new().bold()),
                Span::raw("    ↑ "),
                Span::styled(format!("{}/s", stats::bytes(client.speed.1)), Style::new().bold()),
            ]));
            if let Some(c) = client.counts {
                lines.push(Line::from(Span::styled(
                    format!("  since it is on: ↓ {}  ↑ {}  ·  {} connections open, {} in all", stats::bytes(c.down), stats::bytes(c.up), c.open, c.all),
                    dim,
                )));
            }
        }
        None => {
            lines.push(Line::from(vec![Span::styled("  ○ off", off), Span::raw("   the normal connection")]));
        }
    }
    lines.push(Line::default());
    lines.push(match &view.server {
        Some(counts) => {
            let open = counts.map(|c| format!("  ·  {} connections open", c.open)).unwrap_or_default();
            let port = ServerSettings::load().map(|s| format!(" on port {}", s.port)).unwrap_or_default();
            Line::from(vec![Span::raw("  server  "), Span::styled("● on", on), Span::raw(format!("{port}{open}"))])
        }
        None => Line::from(vec![Span::raw("  server  "), Span::styled("○ off", off)]),
    });

    let [top, bottom, keys] = Layout::vertical([Constraint::Length(lines.len() as u16 + 3), Constraint::Min(4), Constraint::Length(2)]).areas(frame.area());
    let title = Line::from(vec![Span::styled(" tunnel ", Style::new().bold()), Span::styled(format!("{} ", view.version), dim)]);
    frame.render_widget(Paragraph::new(lines).block(Block::bordered().border_type(BorderType::Rounded).title(title)), top);
    let log: Vec<Line> = view.log.iter().map(|l| Line::from(Span::styled(format!(" {l}"), dim))).collect();
    frame.render_widget(Paragraph::new(log).wrap(Wrap { trim: false }).block(Block::bordered().border_type(BorderType::Rounded).title(" log ")), bottom);
    let key = |k: &'static str, what: &'static str| [Span::styled(format!(" {k} "), Style::new().reversed()), Span::raw(format!(" {what}   "))];
    let mut help: Vec<Span> = [key("d", "dpi"), key("o", "on"), key("x", "off"), key("r", "report"), key("q", "quit")].into_iter().flatten().collect();
    help.insert(0, Span::raw(" "));
    let said = Line::from(Span::styled(format!(" {}", view.said), dim));
    frame.render_widget(Paragraph::new(vec![Line::from(help), said]), keys);
}

/// Runs a command of this program with the screen put aside, and gives back the last line it wrote.
fn command(word: &str) -> String {
    ratatui::restore();
    let ran = std::env::current_exe().and_then(|exe| std::process::Command::new(exe).arg(word).stdin(std::process::Stdio::inherit()).output());
    match ran {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string()
        }
        Err(e) => format!("tunnel {word}: {e}"),
    }
}

/// The screen, until `q`.
pub fn run() -> io::Result<()> {
    let mut terminal = ratatui::init();
    let mut watch = Watch { last: None };
    let mut said = String::new();
    let result = loop {
        let view = watch.look(&said);
        if let Err(e) = terminal.draw(|frame| draw(frame, &view)) {
            break Err(e);
        }
        if !event::poll(Duration::from_secs(1))? {
            continue;
        }
        let Event::Key(key) = event::read()? else { continue };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        let word = match key.code {
            KeyCode::Char('q') | KeyCode::Esc => break Ok(()),
            KeyCode::Char('d') => "dpi",
            KeyCode::Char('o') => "on",
            KeyCode::Char('x') => "off",
            KeyCode::Char('r') => "report",
            _ => continue,
        };
        said = command(word);
        terminal = ratatui::init();
    };
    ratatui::restore();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn screen(view: &View) -> String {
        let mut terminal = Terminal::new(TestBackend::new(90, 24)).unwrap();
        terminal.draw(|frame| draw(frame, view)).unwrap();
        terminal.backend().buffer().content().iter().map(|c| c.symbol()).collect()
    }

    #[test]
    fn the_screen_says_the_version_what_is_on_and_how_fast() {
        let view = View {
            version: "9.9.9",
            client: Some(Client {
                mode: Mode::Dpi,
                through: None,
                since: Some(Duration::from_secs(4380)),
                counts: Some(Counts { down: 2_100_000_000, up: 140_000_000, open: 34, all: 2300 }),
                speed: (1_200_000, 80_000),
            }),
            server: None,
            log: vec!["www.ibb.istanbul refused the cut".into()],
            said: String::new(),
        };
        let shown = screen(&view);
        for part in ["tunnel", "9.9.9", "● dpi", "on for 1h 13m", "1.2 MB/s", "80.0 KB/s", "34 connections open", "○ off", "refused the cut", "report"] {
            assert!(shown.contains(part), "{part} is not on the screen");
        }
    }

    #[test]
    fn an_off_tunnel_says_so() {
        let view = View { version: "1.0.0", client: None, server: None, log: vec![], said: "○ off".into() };
        assert!(screen(&view).contains("the normal connection"));
    }
}
