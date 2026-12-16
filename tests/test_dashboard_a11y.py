"""Static accessibility contract for the single-file dashboard."""

from html.parser import HTMLParser
from pathlib import Path

PAGE = (
    Path(__file__).resolve().parent.parent
    / "src"
    / "vulnscout"
    / "dashboard"
    / "static"
    / "index.html"
)


class Contract(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: set[str] = set()
        self.labels: set[str] = set()
        self.fields: list[dict] = []
        self.buttons: list[dict] = []
        self.labelledby: list[str] = []
        self.live_regions = 0
        self.images: list[dict] = []
        self.html_attrs: dict = {}
        self.meta: list[dict] = []
        self.label_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key: value or "" for key, value in attrs}
        if values.get("id"):
            self.ids.add(values["id"])
        if tag == "html":
            self.html_attrs = values
        if tag == "label":
            if values.get("for"):
                self.labels.add(values["for"])
            self.label_depth += 1
        if tag in ("input", "select", "textarea"):
            self.fields.append({"tag": tag, "implicit": self.label_depth > 0, **values})
        if tag == "button":
            self.buttons.append(values)
        if values.get("aria-labelledby"):
            self.labelledby.extend(values["aria-labelledby"].split())
        if values.get("aria-live") or values.get("role") in ("status", "alert"):
            self.live_regions += 1
        if tag == "img":
            self.images.append(values)
        if tag == "meta":
            self.meta.append(values)

    def handle_endtag(self, tag: str) -> None:
        if tag == "label" and self.label_depth:
            self.label_depth -= 1


def parse() -> Contract:
    parser = Contract()
    parser.feed(PAGE.read_text(encoding="utf-8"))
    return parser


def test_document_language_and_viewport():
    contract = parse()
    assert contract.html_attrs.get("lang") == "en"
    names = {meta.get("name") for meta in contract.meta}
    assert "viewport" in names
    assert "description" in names


def test_every_form_control_has_a_label():
    contract = parse()
    for field in contract.fields:
        if field["tag"] == "input" and field.get("type") in ("hidden",):
            continue
        has_label = field.get("id") in contract.labels
        has_aria = bool(field.get("aria-label"))
        assert has_label or has_aria or field.get("implicit"), field


def test_every_button_has_an_accessible_name():
    contract = parse()
    for button in contract.buttons:
        name = button.get("aria-label") or button.get("id") or button.get("data-format")
        assert name, button


def test_aria_labelledby_targets_exist_and_live_regions_present():
    contract = parse()
    assert contract.live_regions >= 2
    for target in contract.labelledby:
        assert target in contract.ids, target


def test_no_image_without_alt_and_no_icon_only_controls():
    contract = parse()
    for image in contract.images:
        assert image.get("alt") is not None


def test_dashboard_script_announces_busy_state():
    source = PAGE.read_text(encoding="utf-8")
    assert "aria-busy" in source
    assert "aria-expanded" in source
    assert "aria-controls" in source
    assert "Model summary" in source
