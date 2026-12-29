//! The locations: the countries by kind of server, the pages of a country
//! and of a city, and the search. A country and a city open their page,
//! which has the button that connects; a server connects.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::glib;
use velia_client::client::{Reply, Request, ServerRow};
use velia_client::lists::{ListInput, Row, RowKind, Tab, connection_rows, search_rows};

use crate::core::{Change, core};
use crate::{actions, countries, t, tn, window};

/// The longest text the daemon looks for.
const MAX_QUERY: usize = 64;
/// The width of every list, as the boxed lists of the other views.
const WIDTH: i32 = 600;

/// How many rows are made at once: a city may have hundreds of servers, and
/// the others follow while the page is already on screen.
const AT_ONCE: usize = 120;

/// What a list shows, from top to bottom.
#[derive(Clone, Default, PartialEq)]
struct Content {
    top: Option<Top>,
    groups: Vec<Group>,
}

/// The top of the page of a country or of a city.
#[derive(Clone, PartialEq)]
struct Top {
    row: Row,
    description: String,
}

/// One boxed list.
#[derive(Clone, PartialEq)]
struct Group {
    title: Option<String>,
    description: Option<String>,
    rows: Vec<Row>,
}

impl Content {
    /// Adds a group; nothing without rows.
    fn add(&mut self, title: Option<String>, rows: Vec<Row>) {
        if !rows.is_empty() {
            self.groups.push(Group {
                title,
                description: None,
                rows,
            });
        }
    }

    /// Whether `other` has the same rows in the same places, whatever they
    /// say: their widgets can stay.
    fn same_places(&self, other: &Content) -> bool {
        self.top.is_some() == other.top.is_some()
            && self.groups.len() == other.groups.len()
            && self.groups.iter().zip(&other.groups).all(|(a, b)| {
                a.title == b.title
                    && a.description == b.description
                    && a.rows.len() == b.rows.len()
                    && a.rows.iter().zip(&b.rows).all(|(a, b)| a.key == b.key)
            })
    }
}

mod imp {
    use super::*;

    /// One row of the lists.
    #[derive(Default)]
    pub struct LocationRow {
        pub flag: gtk::Image,
        pub title: gtk::Label,
        pub subtitle: gtk::Label,
        pub state: gtk::Image,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for LocationRow {
        const NAME: &'static str = "VeliaLocationRow";
        type Type = super::LocationRow;
        type ParentType = gtk::Box;
    }

    impl ObjectImpl for LocationRow {
        fn constructed(&self) {
            self.parent_constructed();
            let row = self.obj();
            row.set_spacing(12);
            row.add_css_class("location");
            self.flag.set_width_request(countries::FLAG_SIZE);
            self.flag
                .set_accessible_role(gtk::AccessibleRole::Presentation);
            for label in [&self.title, &self.subtitle] {
                label.set_xalign(0.0);
                label.set_ellipsize(gtk::pango::EllipsizeMode::End);
            }
            self.subtitle.set_css_classes(&["caption", "dimmed"]);
            let texts = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .valign(gtk::Align::Center)
                .hexpand(true)
                .spacing(3)
                .build();
            texts.append(&self.title);
            texts.append(&self.subtitle);
            row.append(&self.flag);
            row.append(&texts);
            row.append(&self.state);
        }
    }

    impl WidgetImpl for LocationRow {}
    impl BoxImpl for LocationRow {}
}

glib::wrapper! {
    pub struct LocationRow(ObjectSubclass<imp::LocationRow>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

/// Whether the row opens a page.
fn opens(row: &Row) -> bool {
    matches!(row.kind, RowKind::Country | RowKind::City) && !row.locked
}

/// What a row says under its name: for a server where it is, how busy it is
/// and what it offers beyond the usual.
fn subtitle(row: &Row) -> String {
    if row.maintenance {
        return t!("Under maintenance");
    }
    if row.kind != RowKind::Server {
        return row.subtitle.clone();
    }
    let place = if row.entry_code.is_empty() {
        row.subtitle.clone()
    } else {
        t!("Via %1", row.subtitle)
    };
    let mut parts = vec![place, t!("%1% load", row.load)];
    for (bit, name) in [(4, "P2P"), (2, "Tor")] {
        if row.features & bit != 0 {
            parts.push(name.to_string());
        }
    }
    parts.retain(|part| !part.is_empty());
    parts.join(" · ")
}

/// The icon at the end of a row and what it means.
fn state(row: &Row) -> Option<(&'static str, String)> {
    if row.locked {
        Some(("system-lock-screen-symbolic", t!("Requires a Paid Plan")))
    } else if opens(row) {
        Some(("go-next-symbolic", String::new()))
    } else if row.current {
        Some(("object-select-symbolic", t!("Connected")))
    } else {
        None
    }
}

impl LocationRow {
    fn show(&self, row: &Row) {
        let imp = self.imp();
        if row.kind == RowKind::Fastest {
            countries::set_symbol(&imp.flag, "power-profile-performance-symbolic");
        } else {
            countries::set_flag(&imp.flag, &row.code);
        }
        // Inside a country every row would have the same one.
        imp.flag
            .set_visible(!row.code.is_empty() || row.kind == RowKind::Fastest);
        imp.title.set_label(&row.title);
        let mut subtitle = subtitle(row);
        if row.current && opens(row) {
            subtitle = [t!("Connected"), subtitle]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
        }
        imp.subtitle.set_visible(!subtitle.is_empty());
        imp.subtitle.set_label(&subtitle);
        let state = state(row);
        imp.state.set_visible(state.is_some());
        if let Some((icon, tooltip)) = state {
            imp.state.set_icon_name(Some(icon));
            imp.state
                .set_tooltip_text(Some(tooltip.as_str()).filter(|text| !text.is_empty()));
        }
        if let Some(line) = self.parent() {
            line.update_property(&[gtk::accessible::Property::Label(&spoken(row))]);
        }
        let faint = row.locked || row.maintenance;
        for widget in [imp.flag.upcast_ref::<gtk::Widget>(), imp.title.upcast_ref()] {
            widget.set_opacity(if faint { 0.55 } else { 1.0 });
        }
    }
}

/// What a screen reader says of the whole row.
fn spoken(row: &Row) -> String {
    let mut parts = vec![row.title.clone(), subtitle(row)];
    if row.locked {
        parts.push(t!("Requires a paid plan"));
    } else if row.current {
        parts.push(t!("Connected"));
    }
    parts.retain(|part| !part.is_empty());
    parts.join(", ")
}

/// The flag, the name, what is there and the button that connects.
fn top(row: &Row, description: &str) -> (gtk::Box, gtk::Button) {
    let top = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .margin_top(24)
        .margin_bottom(12)
        .build();
    let flag = countries::flag(&row.code);
    flag.set_pixel_size(64);
    top.append(&flag);
    top.append(
        &gtk::Label::builder()
            .label(&row.title)
            .wrap(true)
            .justify(gtk::Justification::Center)
            .css_classes(["title-1"])
            .accessible_role(gtk::AccessibleRole::Heading)
            .build(),
    );
    top.append(
        &gtk::Label::builder()
            .label(description)
            .wrap(true)
            .justify(gtk::Justification::Center)
            .build(),
    );
    let button = gtk::Button::builder()
        .use_underline(true)
        .halign(gtk::Align::Center)
        .margin_top(12)
        .css_classes(["pill"])
        .build();
    if row.current {
        button.set_label(&t!("_Disconnect"));
        button.connect_clicked(|_| {
            actions::disconnect();
            window::show_connection();
        });
    } else {
        button.set_label(&t!("_Connect"));
        button.add_css_class("suggested-action");
        button.set_sensitive(!row.maintenance);
        let row = row.clone();
        button.connect_clicked(move |_| actions::activate(&row));
    }
    top.append(&button);
    (top, button)
}

struct List {
    view: gtk::ScrolledWindow,
    column: gtk::Box,
    shown: RefCell<Content>,
    /// The rows of each group made so far.
    rows: RefCell<Vec<Vec<LocationRow>>>,
    /// Where the top of the page is, and its button.
    top: adw::Bin,
    button: RefCell<Option<gtk::Button>>,
    /// Changes when the rows are made again: what was still being made stops.
    round: Cell<u32>,
    activated: Box<dyn Fn(&Row)>,
}

impl List {
    /// `activated` gets the row the user chose.
    fn new(activated: impl Fn(&Row) + 'static) -> Rc<Self> {
        let column = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .margin_start(12)
            .margin_end(12)
            .margin_bottom(24)
            .build();
        let top = adw::Bin::new();
        let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
        content.append(&top);
        content.append(&column);
        let view = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(
                &adw::Clamp::builder()
                    .maximum_size(WIDTH + 24)
                    .child(&content)
                    .build(),
            )
            .build();
        Rc::new(Self {
            view,
            column,
            shown: RefCell::default(),
            rows: RefCell::default(),
            top,
            button: RefCell::default(),
            round: Cell::default(),
            activated: Box::new(activated),
        })
    }

    /// Changes the rows in their place when they are the same ones: the
    /// scroll and the focus stay.
    fn show(self: &Rc<Self>, content: Content) {
        let old = self.shown.replace(content);
        let content = self.shown.borrow();
        if old.top != content.top {
            self.show_top(content.top.as_ref());
        }
        if old.same_places(&content) {
            for (group, widgets) in self.rows.borrow().iter().enumerate() {
                for (at, widget) in widgets.iter().enumerate() {
                    let row = &content.groups[group].rows[at];
                    if old.groups[group].rows[at] != *row {
                        widget.show(row);
                    }
                }
            }
            return;
        }
        self.round.set(self.round.get() + 1);
        self.rows.borrow_mut().clear();
        while let Some(child) = self.column.first_child() {
            self.column.remove(&child);
        }
        for (index, group) in content.groups.iter().enumerate() {
            if let Some(title) = &group.title {
                self.column
                    .append(&heading(title, group.description.as_deref()));
            }
            let list = gtk::ListBox::builder()
                .selection_mode(gtk::SelectionMode::None)
                .css_classes(["boxed-list"])
                .build();
            let weak = Rc::downgrade(self);
            list.connect_row_activated(move |_, line| {
                let Some(this) = weak.upgrade() else { return };
                let row = usize::try_from(line.index()).ok().and_then(|at| {
                    let shown = this.shown.borrow();
                    shown.groups.get(index)?.rows.get(at).cloned()
                });
                if let Some(row) = row {
                    (this.activated)(&row);
                }
            });
            // The arrows go on from one list to the next, and to the button
            // above the first.
            let weak = Rc::downgrade(self);
            list.connect_keynav_failed(move |list, direction| {
                let mut next = Some(list.clone().upcast::<gtk::Widget>());
                loop {
                    next = next.and_then(|widget| match direction {
                        gtk::DirectionType::Up => widget.prev_sibling(),
                        gtk::DirectionType::Down => widget.next_sibling(),
                        _ => None,
                    });
                    match &next {
                        Some(widget) if widget.is::<gtk::ListBox>() => {
                            widget.child_focus(direction);
                            return glib::Propagation::Stop;
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
                if direction == gtk::DirectionType::Up
                    && let Some(this) = weak.upgrade()
                {
                    this.focus_button();
                }
                glib::Propagation::Proceed
            });
            self.column.append(&list);
            self.rows.borrow_mut().push(Vec::new());
            self.fill(index, &list, &group.rows);
        }
    }

    /// Makes the next rows of the group `index`, and the others later.
    fn fill(self: &Rc<Self>, index: usize, list: &gtk::ListBox, rows: &[Row]) {
        let made = self.rows.borrow()[index].len();
        for row in rows.iter().skip(made).take(AT_ONCE) {
            let widget: LocationRow = glib::Object::new();
            list.append(
                &gtk::ListBoxRow::builder()
                    .child(&widget)
                    .activatable(true)
                    .build(),
            );
            widget.show(row);
            self.rows.borrow_mut()[index].push(widget);
        }
        if made + AT_ONCE >= rows.len() {
            return;
        }
        let (weak, list, round) = (Rc::downgrade(self), list.clone(), self.round.get());
        glib::idle_add_local_once(move || {
            if let Some(this) = weak.upgrade().filter(|this| this.round.get() == round) {
                let rows = this.shown.borrow().groups[index].rows.clone();
                this.fill(index, &list, &rows);
            }
        });
    }

    fn show_top(&self, shown: Option<&Top>) {
        let focused = self.button.take().is_some_and(|b| b.has_focus());
        let Some(shown) = shown else {
            self.top.set_child(gtk::Widget::NONE);
            return;
        };
        let (widget, button) = top(&shown.row, &shown.description);
        self.top.set_child(Some(&widget));
        if focused {
            button.grab_focus();
        }
        self.button.replace(Some(button));
    }

    /// Return connects as soon as a page is open.
    fn focus_button(&self) {
        if let Some(button) = &*self.button.borrow() {
            button.grab_focus();
        }
    }
}

fn heading(title: &str, description: Option<&str>) -> gtk::Box {
    let heading = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(6)
        .margin_top(24)
        .margin_bottom(12)
        .build();
    let label = |text: &str, class: &str, role| {
        gtk::Label::builder()
            .label(text)
            .xalign(0.0)
            .wrap(true)
            .css_classes([class])
            .accessible_role(role)
            .build()
    };
    heading.append(&label(title, "heading", gtk::AccessibleRole::Heading));
    if let Some(description) = description {
        heading.append(&label(description, "dimmed", gtk::AccessibleRole::Label));
    }
    heading
}

/// The state of the view.
struct Locations {
    tab: Cell<Tab>,
    /// The servers read so far, by country: read again when they change.
    servers: RefCell<HashMap<String, Vec<ServerRow>>>,
}

thread_local! {
    static STATE: Locations = Locations {
        tab: Cell::new(Tab::All),
        servers: RefCell::default(),
    };
}

fn shown_tab() -> Tab {
    STATE.with(|state| state.tab.get())
}

/// The rows of the list of `tab` with the rows `open` expanded.
fn rows(tab: Tab, open: BTreeSet<String>) -> Vec<Row> {
    let snapshot = core().snapshot();
    STATE.with(|state| {
        connection_rows(&ListInput {
            tab,
            countries: &core().countries(),
            servers: &state.servers.borrow(),
            expanded: &open,
            max_tier: snapshot.max_tier,
            current: core().online().then_some(&snapshot.connection),
            name: &countries::name,
        })
    })
}

/// The row `key` and the rows right under it.
fn inside(rows: &[Row], key: &str) -> Option<(Row, Vec<Row>)> {
    let at = rows.iter().position(|row| row.key == key)?;
    let parent = rows[at].clone();
    let children = rows[at + 1..]
        .iter()
        .take_while(|row| row.depth > parent.depth)
        .filter(|row| row.depth == parent.depth + 1)
        .cloned()
        .collect();
    Some((parent, children))
}

/// How many servers there are under each city of `rows`, by the city's key.
fn servers_by_city(rows: &[Row]) -> BTreeMap<String, u32> {
    let mut counts = BTreeMap::new();
    let mut city = None;
    for row in rows {
        match row.kind {
            RowKind::City => city = Some(row.key.clone()),
            RowKind::Server if row.depth == 2 => {
                if let Some(city) = &city {
                    *counts.entry(city.clone()).or_default() += 1;
                }
            }
            _ => city = None,
        }
    }
    counts
}

/// The city of the servers `rows`, when they are all in the same one.
fn only_city(rows: &[Row]) -> Option<String> {
    let mut cities = rows
        .iter()
        .filter(|row| row.kind == RowKind::Server && row.entry_code.is_empty())
        .map(|row| &row.subtitle);
    let first = cities.next().filter(|city| !city.is_empty())?;
    cities.all(|city| city == first).then(|| first.clone())
}

/// What the page of the row `key` shows; `None` while its servers are not
/// read.
fn page_content(tab: Tab, code: &str, key: &str) -> Option<Content> {
    let country_key = format!("country:{code}");
    let country = rows(tab, [country_key.clone()].into());
    let mut open: BTreeSet<String> = country
        .iter()
        .filter(|row| row.kind == RowKind::City)
        .map(|row| row.key.clone())
        .collect();
    open.insert(country_key);
    let all = rows(tab, open);
    let (parent, mut children) = inside(&all, key).filter(|(_, rows)| !rows.is_empty())?;
    let counts = servers_by_city(&all);
    let cities = children
        .iter()
        .filter(|row| row.kind == RowKind::City)
        .count();
    let servers = if cities > 0 {
        counts.values().sum::<u32>() + (children.len() - cities) as u32
    } else {
        children.len() as u32
    };
    for row in &mut children {
        // The page says the country, and the page of a city the city.
        row.code = String::new();
        if row.kind == RowKind::City {
            let servers = counts.get(&row.key).copied().unwrap_or(0);
            row.subtitle = tn!("%1 server", "%1 servers", servers);
        }
    }
    // With one city only, the page says it once.
    let city = only_city(&children);
    if city.is_some() {
        for row in children.iter_mut().filter(|row| row.entry_code.is_empty()) {
            row.subtitle = String::new();
        }
    }
    let servers = tn!("%1 server", "%1 servers", servers);
    let description = if parent.maintenance {
        t!("Under maintenance")
    } else if parent.kind == RowKind::City {
        format!("{} · {servers}", countries::name(code))
    } else if cities > 0 {
        let cities = tn!("%1 city", "%1 cities", cities as u32);
        format!("{cities} · {servers}")
    } else if let Some(city) = city {
        format!("{city} · {servers}")
    } else {
        servers
    };
    let mut content = Content {
        top: Some(Top {
            row: parent,
            description,
        }),
        groups: Vec::new(),
    };
    let (cities, servers): (Vec<Row>, Vec<Row>) =
        children.into_iter().partition(|r| r.kind == RowKind::City);
    content.add(Some(t!("Cities")), cities);
    content.add(Some(t!("Servers")), servers);
    Some(content)
}

/// Reads the servers of `country`, then `done`.
fn read_servers(country: &str, done: impl FnOnce() + 'static) {
    let country = country.to_string();
    glib::spawn_future_local(async move {
        let request = Request::ListServers {
            country: Some(country.clone()),
            query: None,
        };
        if let Some(Ok(Reply::Servers(servers))) = core().call(request).await {
            STATE.with(|state| state.servers.borrow_mut().insert(country, servers));
        }
        done();
    });
}

/// The page of the country `code`, for the map.
pub fn open_country(code: &str) {
    let key = format!("country:{code}");
    if let Some(row) = rows(Tab::All, BTreeSet::new())
        .iter()
        .find(|row| row.key == key)
    {
        choose(row, Tab::All);
    }
}

/// The user chose a row: its page opens, or the connection starts.
fn choose(row: &Row, tab: Tab) {
    if opens(row) {
        open_page(row, tab);
    } else {
        actions::activate(row);
    }
}

fn open_page(row: &Row, tab: Tab) {
    let (code, key) = (row.code.clone(), row.key.clone());
    let list = List::new(glib::clone!(
        #[strong]
        code,
        move |row| {
            // The rows of a page leave the country out.
            let mut row = row.clone();
            row.code.clone_from(&code);
            choose(&row, tab);
        }
    ));
    let spinner = adw::Spinner::builder()
        .width_request(48)
        .height_request(48)
        .halign(gtk::Align::Center)
        .valign(gtk::Align::Center)
        .build();
    let failed = adw::StatusPage::builder()
        .icon_name("network-error-symbolic")
        .title(t!("Could Not Load the Servers"))
        .build();
    let stack = gtk::Stack::new();
    stack.add_named(&spinner, Some("loading"));
    stack.add_named(&failed, Some("failed"));
    stack.add_named(&list.view, Some("list"));

    let show = Rc::new(glib::clone!(
        #[weak]
        stack,
        #[strong]
        list,
        #[strong]
        code,
        move |read: bool| match page_content(tab, &code, &key) {
            Some(content) => {
                list.show(content);
                stack.set_visible_child_name("list");
            }
            None => stack.set_visible_child_name(if read { "failed" } else { "loading" }),
        }
    ));
    show(false);
    let refresh = Rc::new(glib::clone!(
        #[strong]
        show,
        move || {
            let show = show.clone();
            read_servers(&code, move || show(true));
        }
    ));
    refresh();
    let started = Cell::new(false);
    core().watch(&stack, move |_, change| {
        if !started.replace(true) {
            return;
        }
        match change {
            Change::State => show(false),
            Change::Servers => refresh(),
            _ => {}
        }
    });

    let view = adw::ToolbarView::new();
    view.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
    view.set_content(Some(&stack));
    let page = adw::NavigationPage::new(&view, &row.title);
    page.connect_shown(glib::clone!(
        #[strong]
        list,
        move |_| list.focus_button()
    ));
    // The servers may come after the page.
    stack.connect_visible_child_name_notify(move |_| {
        let list = list.clone();
        glib::idle_add_local_once(move || list.focus_button());
    });
    window::push(&page);
}

/// The countries of the shown kind; `None` while there is none.
fn country_content() -> Option<Content> {
    let rows = rows(shown_tab(), BTreeSet::new());
    let (mut fastest, countries): (Vec<Row>, Vec<Row>) = rows
        .into_iter()
        .partition(|row| row.kind == RowKind::Fastest);
    if countries.is_empty() {
        return None;
    }
    for row in &mut fastest {
        row.title = t!("Fastest Country");
        row.subtitle = t!("The best server for where you are");
    }
    let locked = countries.iter().all(|row| row.locked);
    let mut content = Content::default();
    content.add(None, fastest);
    content.groups.push(Group {
        title: Some(t!("Countries")),
        description: locked.then(|| t!("Choosing a location requires a paid plan")),
        rows: countries,
    });
    Some(content)
}

/// What the search finds: countries, cities, and the servers whose name has
/// the text (those of a city that has it are on its page).
async fn find(query: String) -> Content {
    let request = Request::ListServers {
        country: None,
        query: Some(query.chars().take(MAX_QUERY).collect()),
    };
    let found = match core().call(request).await {
        Some(Ok(Reply::Servers(servers))) => servers,
        _ => Vec::new(),
    };
    let rows = search_rows(
        &query,
        &core().countries(),
        &found,
        core().snapshot().max_tier,
        &countries::name,
    );
    let snapshot = core().snapshot();
    let here = &snapshot.connection;
    let query = query.to_lowercase();
    let mut kinds: BTreeMap<u8, Vec<Row>> = BTreeMap::new();
    for mut row in rows {
        row.current = core().online()
            && match row.kind {
                RowKind::Country => here.country.as_ref() == Some(&row.code),
                RowKind::City => {
                    here.country.as_ref() == Some(&row.code)
                        && here.city.as_ref() == Some(&row.title)
                }
                _ => here.server.as_ref() == Some(&row.title),
            };
        let kind = match row.kind {
            RowKind::Country => 0,
            RowKind::City => {
                row.subtitle = countries::name(&row.code);
                1
            }
            _ if row.title.to_lowercase().contains(&query) => 2,
            _ => continue,
        };
        kinds.entry(kind).or_default().push(row);
    }
    let mut content = Content::default();
    for (kind, title) in [(0, t!("Countries")), (1, t!("Cities")), (2, t!("Servers"))] {
        content.add(Some(title), kinds.remove(&kind).unwrap_or_default());
    }
    content
}

/// The kinds of server to choose from.
fn kinds() -> adw::ToggleGroup {
    let kinds = adw::ToggleGroup::builder()
        .css_classes(["round"])
        .halign(gtk::Align::Center)
        .margin_top(6)
        .margin_bottom(12)
        .margin_start(12)
        .margin_end(12)
        .build();
    for (tab, label, tooltip) in [
        (Tab::All, t!("All"), t!("Every Location")),
        (
            Tab::SecureCore,
            t!("Secure Core"),
            t!("Through a Second Server in a Privacy-Friendly Country"),
        ),
        (Tab::P2p, t!("P2P"), t!("Servers That Allow File Sharing")),
        (Tab::Tor, t!("Tor"), t!("Servers That Use the Tor Network")),
    ] {
        kinds.add(
            adw::Toggle::builder()
                .name(tab.as_str())
                .label(label)
                .tooltip(tooltip)
                .build(),
        );
    }
    kinds.set_active_name(Some(Tab::All.as_str()));
    kinds
}

pub fn view(window: &adw::ApplicationWindow, button: &gtk::ToggleButton) -> gtk::Box {
    let list = List::new(|row| choose(row, shown_tab()));
    let found = List::new(|row| choose(row, Tab::All));
    let kinds = kinds();
    let entry = gtk::SearchEntry::builder()
        .placeholder_text(t!("Search countries, cities and servers"))
        .hexpand(true)
        .build();
    let bar = gtk::SearchBar::builder()
        .child(
            &adw::Clamp::builder()
                .maximum_size(400)
                .child(&entry)
                .build(),
        )
        .build();
    bar.connect_entry(&entry);
    bar.bind_property("search-mode-enabled", button, "active")
        .bidirectional()
        .sync_create()
        .build();

    let none = adw::StatusPage::builder()
        .icon_name("system-search-symbolic")
        .title(t!("No Results Found"))
        .description(t!("Try a different search"))
        .build();
    let empty = adw::StatusPage::builder()
        .icon_name("mark-location-symbolic")
        .title(t!("No Locations"))
        .description(t!("The list of servers is not available yet"))
        .build();
    let stack = gtk::Stack::builder().vexpand(true).build();
    stack.add_named(&list.view, Some("list"));
    stack.add_named(&found.view, Some("found"));
    stack.add_named(&none, Some("none"));
    stack.add_named(&empty, Some("empty"));

    // The answer of an older search is not shown.
    let latest = Rc::new(Cell::new(0_u32));
    let refresh = Rc::new(glib::clone!(
        #[weak]
        stack,
        #[weak]
        entry,
        #[weak]
        kinds,
        move || {
            let query = entry.text().trim().to_string();
            latest.set(latest.get() + 1);
            kinds.set_visible(query.is_empty());
            if query.is_empty() {
                let content = country_content();
                stack.set_visible_child_name(if content.is_some() { "list" } else { "empty" });
                list.show(content.unwrap_or_default());
                return;
            }
            let (found, latest, asked) = (found.clone(), latest.clone(), latest.get());
            glib::spawn_future_local(async move {
                let content = find(query).await;
                if latest.get() == asked {
                    let any = !content.groups.is_empty();
                    stack.set_visible_child_name(if any { "found" } else { "none" });
                    found.show(content);
                }
            });
        }
    ));
    entry.connect_search_changed(glib::clone!(
        #[strong]
        refresh,
        move |_| refresh()
    ));
    kinds.connect_active_name_notify(glib::clone!(
        #[strong]
        refresh,
        move |kinds| {
            let tab = kinds.active_name().and_then(|name| Tab::parse(&name));
            STATE.with(|state| state.tab.set(tab.unwrap_or_default()));
            refresh();
        }
    ));
    core().watch(&stack, move |_, change| {
        if matches!(change, Change::State | Change::Servers) {
            refresh();
        }
    });

    let view = gtk::Box::new(gtk::Orientation::Vertical, 0);
    view.append(&bar);
    view.append(&kinds);
    view.append(&stack);
    // Typing anywhere in this view searches.
    view.connect_map(glib::clone!(
        #[weak]
        bar,
        #[weak]
        window,
        move |_| bar.set_key_capture_widget(Some(&window))
    ));
    view.connect_unmap(glib::clone!(
        #[weak]
        bar,
        move |_| bar.set_key_capture_widget(gtk::Widget::NONE)
    ));
    view
}

#[cfg(test)]
mod tests {
    use velia_client::client::Target;

    use super::*;

    fn row(kind: RowKind, key: &str, depth: u8) -> Row {
        let input = ListInput {
            tab: Tab::All,
            countries: &[],
            servers: &HashMap::new(),
            expanded: &BTreeSet::new(),
            max_tier: 2,
            current: None,
            name: &str::to_string,
        };
        let mut row = connection_rows(&input).remove(0);
        row.kind = kind;
        row.key = key.to_string();
        row.depth = depth;
        row.target = Target::new();
        row
    }

    fn world() -> Vec<Row> {
        vec![
            row(RowKind::Country, "country:CH", 0),
            row(RowKind::City, "city:CH/Geneva", 1),
            row(RowKind::Server, "server:CH#2", 2),
            row(RowKind::Server, "server:CH#3", 2),
            row(RowKind::City, "city:CH/Zurich", 1),
            row(RowKind::Server, "server:CH#1", 2),
            row(RowKind::Country, "country:IT", 0),
            row(RowKind::Server, "server:IT#1", 1),
        ]
    }

    #[test]
    fn a_page_holds_the_next_level_only() {
        let keys = |key: &str| -> Option<Vec<String>> {
            let (_, rows) = inside(&world(), key)?;
            Some(rows.into_iter().map(|r| r.key).collect())
        };
        assert_eq!(
            keys("country:CH").unwrap(),
            ["city:CH/Geneva", "city:CH/Zurich"]
        );
        assert_eq!(keys("city:CH/Zurich").unwrap(), ["server:CH#1"]);
        assert_eq!(keys("country:IT").unwrap(), ["server:IT#1"]);
        assert_eq!(keys("country:FR"), None);
    }

    #[test]
    fn servers_are_counted_by_city() {
        let counts = servers_by_city(&world());
        assert_eq!(counts["city:CH/Geneva"], 2);
        assert_eq!(counts["city:CH/Zurich"], 1);
        assert_eq!(counts.len(), 2);
    }

    #[test]
    fn rows_that_only_say_something_else_stay_in_place() {
        let content = |rows: Vec<Row>| {
            let mut content = Content::default();
            content.add(None, Vec::new());
            content.add(Some("Countries".into()), rows);
            content
        };
        let before = content(world());
        assert_eq!(before.groups.len(), 1);
        let mut rows = world();
        rows[2].load = 90;
        assert!(before != content(rows.clone()));
        assert!(before.same_places(&content(rows.clone())));
        rows.swap(0, 1);
        assert!(!before.same_places(&content(rows)));
    }
}
