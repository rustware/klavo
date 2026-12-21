//! Draws an [`App`] into a terminal frame.
//!
//! Every string that came from the repository is made safe to print before
//! it is drawn, and a cell that is too narrow for its text is cut with `…`.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Cell, Clear, Paragraph, Row, Table, TableState, Wrap};

use super::app::{App, Dialog, FileRow, Focus, Loaded, MemberRow};
use crate::term::clean_line;

/// The smallest window the view is drawn in.
pub const MIN_WIDTH: u16 = 60;
pub const MIN_HEIGHT: u16 = 12;

const KEYS: &str = "o onboard  w whoami  a add  g groups  d remove  s sync  e edit  c create  \
                    v set  n new group  t kubernetes  p personal  r reload  ? help  q quit";

const NO_SOPS_YAML: &str = "This repository has no .sops.yaml yet. Press i to set up Klavo here \
                            (klavo init), or q to quit.";

const NO_KLAVO_SECTION: &str = "This .sops.yaml isn't set up for Klavo yet. Press i to set up Klavo \
                                here (klavo init), or q to quit.";

const DIALOG_WIDTH: u16 = 72;

/// What each key does, as the command it runs.
const HELP: &[(&str, &str)] = &[
    ("o", "onboard: klavo onboard"),
    ("w", "whoami: klavo whoami"),
    ("a", "add: klavo add"),
    ("g", "groups: klavo grant / klavo revoke"),
    ("d", "remove: klavo remove"),
    ("s", "sync: klavo sync"),
    ("e", "edit: klavo edit"),
    ("c", "create: klavo edit, on a new file"),
    ("v", "set: klavo set"),
    ("n", "new group: klavo group add"),
    (
        "t",
        "kubernetes: klavo group edit --kubernetes / --no-kubernetes",
    ),
    ("p", "personal folders: klavo personal"),
    ("r", "reload: look at the repository again"),
    ("i", "init: klavo init, when Klavo isn't set up here yet"),
    ("q", "quit"),
    ("Tab", "switch panes; ↑/↓ or j/k move"),
];

/// How wide `s` is on the screen.
fn width(s: &str) -> usize {
    Span::raw(s).width()
}

/// `s`, cut to `max` columns with a trailing `…` when it is wider.
fn cut(s: &str, max: usize) -> String {
    if width(s) <= max {
        return s.to_string();
    }
    let mut out = String::new();
    let mut used = 0;
    let mut buf = [0u8; 4];
    for c in s.chars() {
        let w = width(c.encode_utf8(&mut buf));
        if used + w + 1 > max {
            break;
        }
        out.push(c);
        used += w;
    }
    if max > 0 {
        out.push('…');
    }
    out
}

fn safe(s: &str) -> String {
    clean_line(s).into_owned()
}

struct Look {
    color: bool,
}

impl Look {
    fn fg(&self, color: Color) -> Style {
        if self.color {
            Style::default().fg(color)
        } else {
            Style::default()
        }
    }

    fn state(&self, state: &str) -> Style {
        match state {
            "up to date" => self.fg(Color::Green),
            "needs sync" => self.fg(Color::Yellow),
            "not encrypted" | "can't be read" | "linked or duplicated" => self.fg(Color::Red),
            _ => Style::default(),
        }
    }

    fn border(&self, focused: bool) -> Style {
        match (focused, self.color) {
            (true, true) => Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
            (true, false) => Style::default().add_modifier(Modifier::BOLD),
            _ => Style::default(),
        }
    }
}

const SELECTED: Style = Style::new().add_modifier(Modifier::REVERSED);

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let say = format!("Make the window at least {MIN_WIDTH}×{MIN_HEIGHT}.");
        frame.render_widget(Paragraph::new(say).wrap(Wrap { trim: false }), area);
        return;
    }
    let look = Look { color: app.color() };
    let keys = match app.loaded() {
        Loaded::Ready(_) => KEYS,
        Loaded::NoSopsYaml | Loaded::NoKlavoSection => "i init  ? help  q quit",
        Loaded::Failed(_) => "r reload  w whoami  ? help  q quit",
    };
    let keys_height = width(keys).div_ceil(usize::from(area.width)).clamp(1, 3) as u16;
    let [head, you, attention, body, foot] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(keys_height),
    ])
    .areas(area);

    let title = Line::from(format!("Klavo · {}", safe(app.repo()))).style(Modifier::BOLD);
    frame.render_widget(title, head);
    frame.render_widget(Line::from(format!("You: {}", safe(app.you()))), you);
    frame.render_widget(attention_line(app, &look), attention);
    frame.render_widget(Paragraph::new(keys).wrap(Wrap { trim: false }), foot);

    match app.loaded() {
        Loaded::Ready(_) => {
            let [left, right] =
                Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(60)])
                    .areas(body);
            draw_members(frame, left, app, &look);
            draw_files(frame, right, app, &look);
        }
        Loaded::NoSopsYaml => {
            let text = Paragraph::new(NO_SOPS_YAML).wrap(Wrap { trim: false });
            frame.render_widget(text, body);
        }
        Loaded::NoKlavoSection => {
            let text = Paragraph::new(NO_KLAVO_SECTION).wrap(Wrap { trim: false });
            frame.render_widget(text, body);
        }
        Loaded::Failed(text) => {
            let mut lines: Vec<Line> = text.lines().map(|l| Line::from(safe(l))).collect();
            lines.push(Line::default());
            lines.push(Line::from("Press r to try again, or q to quit."));
            let text = Paragraph::new(lines).wrap(Wrap { trim: false });
            frame.render_widget(text, body);
        }
    }
    if let Some(dialog) = app.dialog() {
        draw_dialog(frame, body, dialog);
    }
}

fn attention_line<'a>(app: &App, look: &Look) -> Line<'a> {
    if !matches!(app.loaded(), Loaded::Ready(_)) {
        return Line::default();
    }
    if app.up_to_date() {
        return Line::styled("Everything is up to date.", look.fg(Color::Green));
    }
    let people = app.needs_onboard();
    let mut parts = Vec::new();
    match people.as_slice() {
        [] => {}
        [one] => parts.push(format!("{one} needs to run klavo onboard")),
        many => parts.push(format!("{} need to run klavo onboard", many.join(", "))),
    }
    let files = match app.attention() {
        0 => None,
        1 => Some("1 file needs attention".to_string()),
        n => Some(format!("{n} files need attention")),
    };
    if let Some(files) = files {
        parts.push(match (app.sync_helps(), people.is_empty()) {
            (true, true) => format!("{files}: press s to sync"),
            // `sync` refuses until everyone has onboarded.
            (true, false) => format!("{files}: press s to sync once they have"),
            (false, _) => files,
        });
    }
    Line::styled(parts.join("; "), look.fg(Color::Yellow))
}

/// The first row to show so the selected one is in view and, where there is
/// room, in the middle.
fn offset_for(selected: usize, len: usize, rows: usize) -> usize {
    if rows == 0 || len <= rows {
        return 0;
    }
    selected.saturating_sub(rows / 2).min(len - rows)
}

fn pane<'a>(title: &'a str, focused: bool, look: &Look) -> Block<'a> {
    let title = if focused {
        Line::styled(format!("▸ {title}"), Modifier::BOLD)
    } else {
        Line::from(title)
    };
    Block::bordered()
        .title(title)
        .border_style(look.border(focused))
}

/// The narrowest the path column is drawn before states are cut.
const PATH_MIN: usize = 16;
/// How far a member's groups are indented under their name.
const GROUPS_INDENT: &str = "  ";

/// `groups`, joined with `, ` in at most `max` columns. The groups that
/// don't fit are left out and counted, as in `default, staging (+4)`; when
/// not even the first fits, it is cut.
fn group_list(groups: &[&str], max: usize) -> String {
    let more = |hidden: usize| {
        if hidden == 0 {
            String::new()
        } else {
            format!(" (+{hidden})")
        }
    };
    if groups.is_empty() {
        return cut("no groups", max);
    }
    for shown in (1..=groups.len()).rev() {
        let line = format!(
            "{}{}",
            groups[..shown].join(", "),
            more(groups.len() - shown)
        );
        if width(&line) <= max {
            return line;
        }
    }
    let rest = more(groups.len() - 1);
    let first = cut(groups[0], max.saturating_sub(width(&rest)).max(2));
    cut(&format!("{first}{rest}"), max)
}

/// What follows a member's name: whether it is you, and whether they need
/// to onboard.
fn marks(m: &MemberRow) -> String {
    let mut marks = String::new();
    if m.me {
        marks.push_str(" (you)");
    }
    if m.unproven {
        marks.push_str(" (needs onboard)");
    }
    marks
}

fn draw_members(frame: &mut Frame, area: Rect, app: &App, look: &Look) {
    let focused = app.focus() == Focus::Members;
    let block = pane("People & machines", focused, look);
    let inner = block.inner(area);
    let groups = app.groups();
    let members = app.members();

    // One column, so a member's groups can use the whole width of the line
    // under their name; the kind is drawn at the end of the name's line.
    let avail = usize::from(inner.width).max(1);
    let kind_w = "machine".len();
    let name_w = avail.saturating_sub(kind_w + 1).max(1);
    let line = |name: String, kind: &str| {
        let pad = name_w.saturating_sub(width(&name));
        format!("{name}{} {kind}", " ".repeat(pad))
    };
    let rows: Vec<Row> = members
        .iter()
        .map(|m| {
            let suffix = marks(m);
            // Cut the name, not the markers, unless there is no room for both.
            let name = if width(&suffix) + 4 <= name_w {
                format!("{}{suffix}", cut(&m.name, name_w - width(&suffix)))
            } else {
                cut(&format!("{}{suffix}", m.name), name_w)
            };
            let theirs: Vec<&str> = groups
                .iter()
                .zip(&m.groups)
                .filter(|(_, on)| **on)
                .map(|(g, _)| g.as_str())
                .collect();
            let list = group_list(&theirs, avail.saturating_sub(width(GROUPS_INDENT)));
            Row::new([Cell::from(Text::from(vec![
                Line::from(line(name, if m.machine { "machine" } else { "person" })),
                Line::styled(format!("{GROUPS_INDENT}{list}"), Modifier::DIM),
            ]))])
            .height(2)
        })
        .collect();
    let head = Row::new([Cell::from(line("Name".into(), "Kind"))]).style(Modifier::BOLD);
    let table = Table::new(rows, [Constraint::Length(avail as u16)])
        .header(head)
        .block(block)
        .row_highlight_style(highlight(focused));
    let visible = usize::from(inner.height).saturating_sub(1) / 2;
    let mut state = table_state(app.member_selected(), members.len(), visible);
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_files(frame: &mut Frame, area: Rect, app: &App, look: &Look) {
    let focused = app.focus() == Focus::Files;
    let mut block = pane("Secrets", focused, look);
    let inner = block.inner(area);
    let files = app.files();
    if let Some(folder) = app.personal_folder() {
        // The folder may not exist yet: git keeps no empty folders.
        let held = match folder.files {
            0 => "empty: press c to create a file there".to_string(),
            1 => "1 file".to_string(),
            n => format!("{n} files"),
        };
        let say = format!("Your folder: {} ({held})", folder.paths.join(", "));
        block = block.title_bottom(cut(&say, usize::from(inner.width)));
    }

    let group_of = |f: &FileRow| match (&f.group, &f.owner) {
        (Some(g), _) => g.clone(),
        (None, Some(owner)) => format!("{owner} only"),
        (None, None) => "no group".into(),
    };
    let group_w = files
        .iter()
        .map(|f| width(&group_of(f)))
        .chain([width("Group")])
        .max()
        .unwrap_or(5)
        .min(12);
    let state_w = files
        .iter()
        .map(|f| width(f.state))
        .chain([width("State")])
        .max()
        .unwrap_or(5)
        .min(usize::from(inner.width).saturating_sub(group_w + 2 + PATH_MIN))
        .max(width("State"));
    let path_w = usize::from(inner.width)
        .saturating_sub(group_w + state_w + 2)
        .max(1);

    let rows: Vec<Row> = files
        .iter()
        .map(|f| {
            Row::new([
                Cell::from(cut(&f.path, path_w)),
                Cell::from(cut(&group_of(f), group_w)),
                Cell::from(cut(f.state, state_w)).style(look.state(f.state)),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [path_w, group_w, state_w].map(|w| Constraint::Length(w as u16)),
    )
    .header(Row::new(["Path", "Group", "State"]).style(Modifier::BOLD))
    .block(block)
    .row_highlight_style(highlight(focused));
    let visible = usize::from(inner.height).saturating_sub(1);
    let mut state = table_state(app.file_selected(), files.len(), visible);
    frame.render_stateful_widget(table, area, &mut state);
}

/// The focused pane's row is inverted; the other pane's selected row, which
/// `e`, `v`, `g` and `d` still act on, is underlined.
fn highlight(focused: bool) -> Style {
    if focused {
        SELECTED
    } else {
        Style::new().add_modifier(Modifier::UNDERLINED)
    }
}

fn table_state(selected: Option<usize>, len: usize, visible: usize) -> TableState {
    match selected {
        Some(s) if len > 0 => {
            let s = s.min(len - 1);
            TableState::default()
                .with_offset(offset_for(s, len, visible))
                .with_selected(Some(s))
        }
        _ => TableState::default(),
    }
}

/// How many lines text of these widths takes once wrapped to `inner` columns.
fn wrapped_lines(widths: &[usize], inner: u16) -> u16 {
    let inner = usize::from(inner).max(1);
    let total: usize = widths
        .iter()
        .map(|w| w.div_ceil(inner).max(1) + usize::from(*w > inner))
        .sum();
    u16::try_from(total).unwrap_or(u16::MAX)
}

fn draw_dialog(frame: &mut Frame, body: Rect, dialog: &Dialog) {
    let box_w = DIALOG_WIDTH.min(body.width.saturating_sub(2)).max(1);
    let inner_w = box_w.saturating_sub(2);
    let hint = |s: &'static str| Line::styled(s, Modifier::DIM);

    let (title, mut lines, hint, cursor): (String, Vec<Line>, Line, Option<usize>) = match dialog {
        Dialog::Help => (
            "Keys".into(),
            HELP.iter()
                .map(|(k, what)| Line::from(format!("{k:<3} {what}")))
                .collect(),
            hint("Enter or Esc closes this"),
            None,
        ),
        Dialog::Message(text) => (
            "Klavo".into(),
            text.lines().map(|l| Line::from(safe(l))).collect(),
            hint("Enter or Esc closes this"),
            None,
        ),
        Dialog::Text { title, value } => (
            safe(title),
            vec![Line::from(format!("{}▌", safe(value)))],
            hint("Enter accepts, Esc cancels"),
            None,
        ),
        Dialog::Checklist {
            title,
            items,
            cursor,
        } => (
            safe(title),
            items
                .iter()
                .map(|(name, on)| {
                    let mark = if *on { "[x]" } else { "[ ]" };
                    Line::from(format!("{mark} {}", safe(name)))
                })
                .collect(),
            hint("Space ticks, Enter accepts, Esc cancels"),
            Some(*cursor),
        ),
        Dialog::Confirm { text, typed } => (
            "Are you sure?".into(),
            text.lines()
                .map(|l| Line::from(safe(l)))
                .chain([Line::from(format!("> {}▌", safe(typed)))])
                .collect(),
            hint("Esc cancels"),
            None,
        ),
        Dialog::Secret { label, len } => (
            "Value".into(),
            vec![Line::from(format!("{}: {}", safe(label), "•".repeat(*len)))],
            hint("Typed hidden. Enter accepts, Esc cancels"),
            None,
        ),
    };

    let widths: Vec<usize> = lines.iter().map(Line::width).collect();
    let wanted = wrapped_lines(&widths, inner_w) + 1 + 2;
    let box_h = wanted.min(body.height).max(1);
    let rows = usize::from(box_h.saturating_sub(3));
    if let Some(cursor) = cursor {
        // One line each, so the cursor's line number is its index.
        let skip = offset_for(cursor, lines.len(), rows);
        if let Some(line) = lines.get_mut(cursor) {
            *line = line.clone().style(SELECTED);
        }
        lines.drain(..skip);
    }
    lines.push(hint);

    let area = Rect {
        x: body.x + (body.width - box_w) / 2,
        y: body.y + (body.height - box_h) / 2,
        width: box_w,
        height: box_h,
    };
    frame.render_widget(Clear, area);
    let block = Block::bordered()
        .title(title)
        .border_style(Style::default().add_modifier(Modifier::BOLD));
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        area,
    );
}
