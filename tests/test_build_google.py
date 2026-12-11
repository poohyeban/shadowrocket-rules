from io import BytesIO
import unittest
from zipfile import ZipFile

from scripts.build_google import resolve_google


def resolve_categories(categories: dict[str, str]) -> tuple[set[str], list[str]]:
    data = BytesIO()
    with ZipFile(data, "w") as archive:
        for category, lines in categories.items():
            archive.writestr(f"upstream/data/{category}", lines)
    with ZipFile(data) as archive:
        return resolve_google(archive)


class GoogleIncludeTests(unittest.TestCase):
    def test_resolves_shared_and_nested_categories_without_filtering_attributes(self):
        rules, categories = resolve_categories({
            "google": "google.com\ninclude:youtube # service\ninclude:firebase\n",
            "youtube": "include:shared\nfull:music.youtube.com\n",
            "firebase": "include:shared\nfirebaseapp.com\n",
            "shared": "google.cn @cn\nads.example @ads\n",
            "unrelated": "unrelated.example\n",
        })
        self.assertEqual(rules, {"google.com", "full:music.youtube.com", "firebaseapp.com",
                                 "google.cn @cn", "ads.example @ads"})
        self.assertEqual(categories, ["firebase", "google", "shared", "youtube"])

    def test_rejects_incomplete_or_ambiguous_includes(self):
        for categories, error in (
            ({"youtube": "youtube.com"}, "Expected one v2fly Google data root"),
            ({"google": "google.com\ninclude:youtube"}, "Missing v2fly include: youtube"),
            ({"google": "include:youtube", "youtube": "include:google"}, "Cyclic v2fly include: google"),
            ({"google": "include:youtube @cn", "youtube": "youtube.com"}, "Invalid v2fly include name"),
            ({"google": "google.com\ninclude:youtube", "youtube": "# empty"}, "Empty v2fly category: youtube"),
        ):
            with self.subTest(categories=categories), self.assertRaisesRegex(ValueError, error):
                resolve_categories(categories)
