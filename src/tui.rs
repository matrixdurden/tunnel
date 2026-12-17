//! The screen of `tunnel` in a terminal: what is on and since when, the speed each way over the last minute, the
//! connections, the server and the last log lines, refreshed every second. The mode is chosen in a list with the
//! arrows and Enter; a newer release is shown at the top, and `u` installs it.
//!
//! A choice runs the same command a person would type (`tunnel dpi`, …) with the screen put aside, so that sudo or
//! Windows' prompt can ask; what the command answers is shown at the bottom when the screen comes back.

use crate::state::{self, Mode, ServerSettings};
use crate::stats::{self, Counts};
use crate::system::{self, Service};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, List, ListItem, ListState, Paragraph, Sparkline, Wrap};
use std::collections::VecDeque;
use std::io;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

/// The minute of speed the graphs show, a second a bar.
const HISTORY: usize = 60;

/// The choices of the list, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Off,
    Dpi,
    On,
    Server,
}

const CHOICES: [Choice; 4] = [Choice::Off, Choice::Dpi, Choice::On, Choice::Server];

/// What the screen shows.
pub struct View {
    pub version: &'static str,
    /// A newer release, when there is one.
    pub newer: Option<String>,
    pub client: Option<Client>,
    /// The server, when it runs: its port and its counts.
    pub server: Option<(Option<u16>, Option<Counts>)>,
    /// Where `on` goes, if a link is kept.
    pub through: Option<String>,
    pub down: Vec<u64>,
    pub up: Vec<u64>,
    pub log: Vec<String>,
    pub said: Vec<String>,
    pub chosen: usize,
    /// The link being typed, while it is.
    pub typing: Option<String>,
}

pub struct Client {
    pub mode: Mode,
    pub since: Option<Duration>,
    pub counts: Option<Counts>,
}

impl View {
    /// Whether a choice is what is on now.
    fn is_on(&self, choice: Choice) -> bool {
        match choice {
            Choice::Off => self.client.is_none(),
            Choice::Dpi => matches!(&self.client, Some(c) if c.mode == Mode::Dpi),
            Choice::On => matches!(&self.client, Some(c) if c.mode == Mode::On),
            Choice::Server => self.server.is_some(),
        }
    }
}

/// What changes from second to second: the counts a second ago, and the minute of speed.
struct Watch {
    last: Option<(Counts, Instant)>,
    down: VecDeque<u64>,
    up: VecDeque<u64>,
}

impl Watch {
    fn new() -> Watch {
        Watch { last: None, down: VecDeque::from(vec![0; HISTORY]), up: VecDeque::from(vec![0; HISTORY]) }
    }

    fn look(&mut self, view: &mut View) {
        let running = system::running(Service::Client);
        let counts = if running { stats::read(Service::Client) } else { None };
        let now = Instant::now();
        let (down, up) = match (counts, self.last) {
            (Some(c), Some((before, at))) => {
                let seconds = now.duration_since(at).as_secs_f64().max(0.1);
                ((c.down.saturating_sub(before.down) as f64 / seconds) as u64, (c.up.saturating_sub(before.up) as f64 / seconds) as u64)
            }
            _ => (0, 0),
        };
        self.last = counts.map(|c| (c, now));
        for (history, value) in [(&mut self.down, down), (&mut self.up, up)] {
            history.pop_front();
            history.push_back(value);
        }
        view.client = running.then(|| Client {
            mode: state::mode().unwrap_or(Mode::Dpi),
            since: state::ready_since().and_then(|t| SystemTime::now().duration_since(t).ok()),
            counts,
        });
        view.server = system::running(Service::Server).then(|| (ServerSettings::load().map(|s| s.port), stats::read(Service::Server)));
        view.through = state::link().map(|l| l.place());
        view.down = self.down.iter().copied().collect();
        view.up = self.up.iter().copied().collect();
        view.log = crate::log::tail(&system::log_path(Service::Client), 8).lines().map(|l| l.to_string()).collect();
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

const GREEN: Color = Color::Green;
const DIM: Color = Color::DarkGray;

fn block(title: &str) -> Block<'_> {
    Block::bordered().border_type(BorderType::Rounded).border_style(Style::new().fg(DIM)).title(Span::styled(format!(" {title} "), Style::new().fg(Color::Gray)))
}

/// Draws the screen.
pub fn draw(frame: &mut Frame, view: &View) {
    let said = view.said.iter().map(|l| (l.len() as u16 + 2).div_ceil(frame.area().width.max(1))).sum::<u16>().max(1);
    let [head, middle, log, keys] = Layout::vertical([Constraint::Length(4), Constraint::Length(10), Constraint::Min(3), Constraint::Length(1 + said)]).areas(frame.area());
    draw_head(frame, head, view);
    let [modes, speed] = Layout::horizontal([Constraint::Length(44), Constraint::Min(30)]).areas(middle);
    draw_modes(frame, modes, view);
    draw_speed(frame, speed, view);
    let lines: Vec<Line> = view.log.iter().map(|l| Line::from(Span::styled(format!(" {l}"), Style::new().fg(DIM)))).collect();
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(block("log")), log);
    draw_keys(frame, keys, view);
    if let Some(text) = &view.typing {
        draw_typing(frame, text);
    }
}

fn draw_head(frame: &mut Frame, area: Rect, view: &View) {
    let bold = Style::new().add_modifier(Modifier::BOLD);
    let mut title = vec![Span::styled(" tunnel ", bold), Span::styled(format!("{} ", view.version), Style::new().fg(DIM))];
    if let Some(newer) = &view.newer {
        title.push(Span::styled(format!(" {newer} is out: u to update "), Style::new().fg(Color::Black).bg(Color::Yellow)));
    }
    let (state, what) = match &view.client {
        Some(c) if c.mode == Mode::Dpi => (Span::styled("  ● DPI ", bold.fg(GREEN)), "past the filter, over this computer's own connection".to_string()),
        Some(_) => (Span::styled("  ● ON ", bold.fg(GREEN)), format!("everything through {}", view.through.as_deref().unwrap_or("the server"))),
        None => (Span::styled("  ○ OFF ", bold.fg(DIM)), "the normal connection".to_string()),
    };
    let since = view.client.as_ref().and_then(|c| c.since).map(|s| format!("   on for {}", duration(s))).unwrap_or_default();
    let line = Line::from(vec![state, Span::raw(format!("  {what}")), Span::styled(since, Style::new().fg(DIM))]);
    let block = Block::bordered().border_type(BorderType::Rounded).border_style(Style::new().fg(if view.client.is_some() { GREEN } else { DIM })).title(Line::from(title));
    frame.render_widget(Paragraph::new(vec![Line::default(), line]).block(block), area);
}

fn draw_modes(frame: &mut Frame, area: Rect, view: &View) {
    let items: Vec<ListItem> = CHOICES
        .iter()
        .map(|&choice| {
            let (name, what) = match choice {
                Choice::Off => ("off", "the normal connection".to_string()),
                Choice::Dpi => ("dpi", "past the filter, no server".to_string()),
                Choice::On => ("on", view.through.as_ref().map(|t| format!("through {t}")).unwrap_or_else(|| "through a server: its link".into())),
                Choice::Server => ("server", match view.server {
                    Some((Some(port), _)) => format!("this computer, port {port}"),
                    _ => "this computer as a server".into(),
                }),
            };
            let mark = if view.is_on(choice) { Span::styled(" ● ", Style::new().fg(GREEN)) } else { Span::styled(" ○ ", Style::new().fg(DIM)) };
            let line = Line::from(vec![mark, Span::styled(format!("{name:<7}"), Style::new().add_modifier(Modifier::BOLD)), Span::styled(what, Style::new().fg(Color::Gray))]);
            if choice == Choice::Server { ListItem::new(vec![Line::default(), line]) } else { ListItem::new(line) }
        })
        .collect();
    let list = List::new(items).block(block("mode")).highlight_style(Style::new().bg(Color::Rgb(40, 44, 52))).highlight_symbol("›");
    let mut state = ListState::default().with_selected(Some(view.chosen));
    frame.render_stateful_widget(list, area, &mut state);
}

fn draw_speed(frame: &mut Frame, area: Rect, view: &View) {
    frame.render_widget(block("speed, the last minute"), area);
    let inner = area.inner(ratatui::layout::Margin { horizontal: 2, vertical: 1 });
    let [down_label, down, up_label, up, totals] = Layout::vertical([Constraint::Length(1), Constraint::Length(2), Constraint::Length(1), Constraint::Length(2), Constraint::Length(1)]).areas(inner);
    let now = |values: &[u64]| values.last().copied().unwrap_or(0);
    let label = |arrow: &str, value: u64| Line::from(vec![Span::raw(format!("{arrow} ")), Span::styled(format!("{}/s", stats::bytes(value)), Style::new().add_modifier(Modifier::BOLD))]);
    frame.render_widget(Paragraph::new(label("↓", now(&view.down))), down_label);
    frame.render_widget(Sparkline::default().data(&view.down).style(Style::new().fg(Color::Cyan)), down);
    frame.render_widget(Paragraph::new(label("↑", now(&view.up))), up_label);
    frame.render_widget(Sparkline::default().data(&view.up).style(Style::new().fg(Color::Magenta)), up);
    let text = match view.client.as_ref().and_then(|c| c.counts) {
        Some(c) => format!("↓ {}  ↑ {}  ·  {} open, {} in all", stats::bytes(c.down), stats::bytes(c.up), c.open, c.all),
        None => "nothing carried: the tunnel is off".to_string(),
    };
    frame.render_widget(Paragraph::new(Span::styled(text, Style::new().fg(DIM))), totals);
}

fn draw_keys(frame: &mut Frame, area: Rect, view: &View) {
    let key = |k: &'static str, what: &'static str| [Span::styled(format!(" {k} "), Style::new().add_modifier(Modifier::REVERSED)), Span::raw(format!(" {what}  "))];
    let mut help: Vec<Span> = vec![Span::raw(" ")];
    help.extend([key("↑↓", "choose"), key("enter", "use"), key("u", "update"), key("r", "report"), key("q", "quit")].into_iter().flatten());
    let mut lines = vec![Line::from(help)];
    lines.extend(view.said.iter().map(|said| Line::from(Span::styled(format!(" {said}"), Style::new().fg(Color::Gray)))));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn draw_typing(frame: &mut Frame, text: &str) {
    let area = frame.area();
    let width = area.width.saturating_sub(8).min(100);
    let place = Rect { x: area.x + (area.width - width) / 2, y: area.y + area.height / 2 - 3, width, height: 5 };
    frame.render_widget(Clear, place);
    let lines = vec![Line::default(), Line::from(vec![Span::raw(" "), Span::raw(text.to_string()), Span::styled("▏", Style::new().fg(GREEN))])];
    frame.render_widget(Paragraph::new(lines).block(block("paste the link of your server, then enter (esc: back)")), place);
}

/// Runs a command of this program with the screen put aside, and gives back the lines it wrote.
fn command(args: &[&str]) -> Vec<String> {
    ratatui::restore();
    let ran = std::env::current_exe().and_then(|exe| std::process::Command::new(exe).args(args).stdin(std::process::Stdio::inherit()).output());
    match ran {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
        }
        Err(e) => vec![format!("tunnel {}: {e}", args.join(" "))],
    }
}

/// What a choice runs, or `None` when a link must be typed first.
fn run_choice(choice: Choice, view: &View) -> Option<Vec<&'static str>> {
    match choice {
        Choice::Off => Some(vec!["off"]),
        Choice::Dpi => Some(vec!["dpi"]),
        Choice::On if view.through.is_some() => Some(vec!["on"]),
        Choice::On => None,
        Choice::Server if view.server.is_some() => Some(vec!["server", "off"]),
        Choice::Server => Some(vec!["server"]),
    }
}

/// The answer worth showing: the links when there are (`tunnel server` gives them), else the last line.
fn worth(lines: Vec<String>) -> Vec<String> {
    let links: Vec<&String> = lines.iter().filter(|l| l.starts_with("tunnel:")).collect();
    match links.as_slice() {
        [] => lines.last().cloned().into_iter().collect(),
        [link] => vec![format!("the link: {link}")],
        [link, ssh, ..] => vec![format!("the link: {link}"), format!("through SSH: {ssh}")],
    }
}

/// The screen, until `q`.
pub fn run() -> io::Result<()> {
    // Whether a newer release is out is asked once, beside the screen.
    let (tell, told) = mpsc::channel();
    std::thread::spawn(move || {
        let latest = tokio::runtime::Builder::new_current_thread().enable_all().build().ok().and_then(|rt| rt.block_on(async { tokio::time::timeout(Duration::from_secs(10), crate::update::latest()).await.ok()?.ok() }));
        let _ = tell.send(latest.filter(|l| crate::update::newer(l)));
    });
    let mut terminal = ratatui::init();
    let mut watch = Watch::new();
    let mut view = View { version: env!("CARGO_PKG_VERSION"), newer: None, client: None, server: None, through: None, down: vec![], up: vec![], log: vec![], said: vec![], chosen: 1, typing: None };
    watch.look(&mut view);
    view.chosen = CHOICES.iter().position(|&c| c != Choice::Off && view.is_on(c)).unwrap_or(1);
    let mut next_look = Instant::now() + Duration::from_secs(1);
    let result = loop {
        if let Ok(newer) = told.try_recv() {
            view.newer = newer;
        }
        if Instant::now() >= next_look {
            watch.look(&mut view);
            next_look = Instant::now() + Duration::from_secs(1);
        }
        if let Err(e) = terminal.draw(|frame| draw(frame, &view)) {
            break Err(e);
        }
        if !event::poll(next_look.saturating_duration_since(Instant::now()))? {
            continue;
        }
        let Event::Key(key) = event::read()? else { continue };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        // Typing a link.
        if let Some(text) = &mut view.typing {
            match key.code {
                KeyCode::Esc => view.typing = None,
                KeyCode::Backspace => _ = text.pop(),
                KeyCode::Char(c) => text.push(c),
                KeyCode::Enter => {
                    let link = text.trim().to_string();
                    view.typing = None;
                    if !link.is_empty() {
                        view.said = command(&["on", &link]);
                        terminal = ratatui::init();
                    }
                }
                _ => {}
            }
            continue;
        }
        let args: Vec<&str> = match key.code {
            KeyCode::Char('q') | KeyCode::Esc => break Ok(()),
            KeyCode::Up | KeyCode::Char('k') => {
                view.chosen = view.chosen.checked_sub(1).unwrap_or(CHOICES.len() - 1);
                continue;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                view.chosen = (view.chosen + 1) % CHOICES.len();
                continue;
            }
            KeyCode::Enter => match run_choice(CHOICES[view.chosen], &view) {
                Some(args) => args,
                None => {
                    view.typing = Some(String::new());
                    continue;
                }
            },
            KeyCode::Char('d') => vec!["dpi"],
            KeyCode::Char('x') => vec!["off"],
            KeyCode::Char('u') => vec!["update"],
            KeyCode::Char('r') => vec!["report"],
            _ => continue,
        };
        view.said = worth(command(&args));
        if args == ["update"] && view.said.iter().any(|l| l.starts_with("tunnel updated:")) {
            // The program on disk is the new one now: the screen goes on in it.
            ratatui::restore();
            return restart_screen();
        }
        terminal = ratatui::init();
        watch.look(&mut view);
    };
    ratatui::restore();
    result
}

/// After an update: the new program's screen, in this terminal.
fn restart_screen() -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let status = std::process::Command::new(exe).status()?;
    std::process::exit(status.code().unwrap_or(0));
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn view() -> View {
        View {
            version: "9.9.9",
            newer: Some("10.0.0".into()),
            client: Some(Client { mode: Mode::Dpi, since: Some(Duration::from_secs(4380)), counts: Some(Counts { down: 2_100_000_000, up: 140_000_000, open: 34, all: 2300 }) }),
            server: None,
            through: None,
            down: (0..60).map(|i| i * 20_000).collect(),
            up: vec![80_000; 60],
            log: vec!["www.ibb.istanbul refused the cut".into()],
            said: vec![],
            chosen: 1,
            typing: None,
        }
    }

    fn screen(view: &View) -> String {
        let mut terminal = Terminal::new(TestBackend::new(100, 28)).unwrap();
        terminal.draw(|frame| draw(frame, view)).unwrap();
        terminal.backend().buffer().content().iter().map(|c| c.symbol()).collect()
    }

    #[test]
    fn the_screen_says_the_version_what_is_on_and_how_fast() {
        let shown = screen(&view());
        for part in ["tunnel", "9.9.9", "10.0.0 is out", "● DPI", "on for 1h 13m", "1.2 MB/s", "80.0 KB/s", "34 open", "through a server", "refused the cut", "update"] {
            assert!(shown.contains(part), "{part} is not on the screen");
        }
    }

    #[test]
    fn an_off_tunnel_says_so_and_a_link_is_asked_for() {
        let mut view = view();
        view.client = None;
        view.typing = Some("tunnel:".into());
        let shown = screen(&view);
        assert!(shown.contains("○ OFF") && shown.contains("the normal connection"));
        assert!(shown.contains("paste the link"));
        assert_eq!(run_choice(Choice::On, &view), None);
        view.through = Some("203.0.113.7:443".into());
        assert_eq!(run_choice(Choice::On, &view), Some(vec!["on"]));
    }
}
