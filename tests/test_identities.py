"""`identities` in users.json: the links between accounts and external IdP users."""

from __future__ import annotations

from pathlib import Path

import pytest

from opencode_config_server.auth import AuthError, User, UserStore, normalize_identities, normalize_identity

from .conftest import write_users


def store_with(config_dir: Path, users: list[dict]) -> UserStore:
    write_users(config_dir, users)
    return UserStore(config_dir / "users.json")


class TestNormalize:
    @pytest.mark.parametrize(
        ("raw", "canonical"),
        [
            ("google:1234567890", "google:1234567890"),
            ("github:583231", "github:583231"),
            ("oidc:00u1abc", "oidc:00u1abc"),
            ("google:email:Ana.Ruiz@Corp.Example", "google:email:ana.ruiz@corp.example"),
            ("  github:email:a@b.c  ", "github:email:a@b.c"),
        ],
    )
    def test_canonical_form(self, raw, canonical):
        assert normalize_identity(raw) == canonical

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            "google",
            "google:",
            "facebook:123",
            "google:email:not-an-address",
            "google:email:@corp.example",
            "google:email:ana@",
            "google:12 34",
            "google:" + "x" * 600,
            42,
            None,
        ],
    )
    def test_rejects_malformed_identities(self, raw):
        with pytest.raises(AuthError):
            normalize_identity(raw)

    def test_a_list_drops_duplicates_and_keeps_order(self):
        assert normalize_identities(["github:1", "google:email:A@b.c", "github:1", "google:email:a@b.c"]) == (
            "github:1",
            "google:email:a@b.c",
        )

    def test_a_list_is_required(self):
        with pytest.raises(AuthError):
            normalize_identities("google:1")


class TestParsing:
    def test_users_without_identities_have_none(self):
        assert User.parse({"name": "ana"}).identities == ()

    def test_identities_are_normalized(self):
        user = User.parse({"name": "ana", "identities": ["google:email:Ana@Corp.Example"]})
        assert user.identities == ("google:email:ana@corp.example",)

    def test_the_error_names_the_user(self):
        with pytest.raises(AuthError, match="ana"):
            User.parse({"name": "ana", "identities": ["nope"]})

    def test_a_malformed_entry_keeps_the_previous_snapshot(self, config_dir):
        store = store_with(config_dir, [{"name": "ana", "identities": ["google:1"]}])
        assert store.get("ana") is not None
        write_users(config_dir, [{"name": "ana", "identities": ["bogus"]}])
        store.reload(force=True)  # two writes in one clock tick can share an mtime
        assert store.error and "identities" in store.error
        assert store.get("ana").identities == ("google:1",)


class TestDuplicates:
    def test_an_identity_may_belong_to_one_account_only(self, config_dir):
        store = store_with(
            config_dir,
            [{"name": "ana", "identities": ["google:1"]}, {"name": "bob", "identities": ["google:1"]}],
        )
        assert store.error is not None
        assert "google:1" in store.error and "ana" in store.error and "bob" in store.error
        assert store.count() == 0, "nothing from a file with a clash is served"

    def test_email_case_does_not_hide_a_duplicate(self, config_dir):
        store = store_with(
            config_dir,
            [
                {"name": "ana", "identities": ["google:email:A@b.c"]},
                {"name": "bob", "identities": ["google:email:a@B.C"]},
            ],
        )
        assert store.error is not None

    def test_the_same_identity_twice_on_one_account_is_fine(self, config_dir):
        store = store_with(config_dir, [{"name": "ana", "identities": ["google:1", "google:1"]}])
        assert store.error is None
        assert store.get("ana").identities == ("google:1",)

    def test_the_same_subject_at_two_providers_is_two_identities(self, config_dir):
        store = store_with(
            config_dir,
            [{"name": "ana", "identities": ["google:1"]}, {"name": "bob", "identities": ["github:1"]}],
        )
        assert store.error is None


class TestLookup:
    @pytest.fixture
    def store(self, config_dir) -> UserStore:
        return store_with(
            config_dir,
            [
                {"name": "ana", "identities": ["google:111", "github:email:ana@corp.example"]},
                {"name": "bob", "identities": ["google:email:bob@corp.example", "github:222"]},
                {"name": "gone", "identities": ["google:333"], "disabled": True},
            ],
        )

    def test_finds_by_a_single_identity(self, store):
        assert store.find_by_identities(["google:111"]).name == "ana"

    def test_unknown_identities_find_nobody(self, store):
        assert store.find_by_identities(["google:999", "github:email:nobody@corp.example"]) is None
        assert store.find_by_identities([]) is None

    def test_order_is_priority_so_a_subject_wins_over_an_email(self, store):
        # bob owns the email, ana owns the subject: the subject listed first wins.
        found = store.find_by_identities(["google:111", "google:email:bob@corp.example"])
        assert found.name == "ana"
        found = store.find_by_identities(["google:email:bob@corp.example", "google:111"])
        assert found.name == "bob"

    def test_email_matching_ignores_case(self, store):
        assert store.find_by_identities(["google:email:BOB@Corp.Example"]).name == "bob"

    def test_a_disabled_account_is_returned_for_the_caller_to_refuse(self, store):
        assert store.find_by_identities(["google:333"]).disabled is True

    def test_malformed_identities_match_nothing(self, store):
        assert store.find_by_identities(["", "nope", "google:111"]).name == "ana"
