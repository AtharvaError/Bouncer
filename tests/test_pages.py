"""Every address opens a complete page that loads nothing from anywhere else."""
import re

import pytest

from bouncer import web

PLACES = ["/", "/tour", "/playground", "/control", "/investigations", "/developers"]


@pytest.mark.parametrize("path", web.PAGES)
def test_page_is_whole(path):
    text = web.page(web.PAGES[path]).body.decode()
    assert "<title>" in text and "Bouncer" in text
    assert not re.search(r"/\*[\w-]+\.(css|js)\*/", text)  # every part was put in
    assert not re.search(r"""(src|href)=["']https?://""", text)
    assert "PRIVATE KEY" not in text


@pytest.mark.parametrize("path", PLACES)
def test_each_place_has_a_guide(path):
    assert f"'{path}':['" in web.page(web.PAGES[path]).body.decode()


def test_each_place_has_its_own_main_object():
    pages = {path: web.page(web.PAGES[path]).body.decode() for path in PLACES}
    for path, text in pages.items():
        assert f'data-page="{path}"' in text
    for path, mark in {"/": 'id="invoice"', "/tour": "When agents work together", "/playground": 'id="strip"',
                       "/control": 'id="queue"', "/investigations": 'id="case"',
                       "/developers": 'id="source"'}.items():
        assert [p for p, text in pages.items() if mark in text] == [path]
