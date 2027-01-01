import os
import stat

import pytest

from xvenom import jobs
from xvenom.launch import UserError, plan_job
from xvenom.models import JobOptions
from xvenom.request import parse_url

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")


def test_create_job_writes_and_lists():
    meta = jobs.create_job([parse_url("https://x.test/s?q=1")], JobOptions(), label="t", source="url")
    d = jobs.job_dir(meta.id)
    assert (d / "targets.json").is_file() and (d / "job.json").is_file()
    (d / "evidence" / "probe.txt").write_text("ok", encoding="utf-8")
    assert [m.id for m in jobs.list_jobs()] == [meta.id]


@posix_only
def test_job_folder_is_private_but_usable():
    meta = jobs.create_job([parse_url("https://x.test/s?q=1")], JobOptions(), label="t", source="url")
    d = jobs.job_dir(meta.id)
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    assert stat.S_IMODE((d / "job.json").stat().st_mode) == 0o600


@posix_only
def test_broken_job_folder_is_repaired():
    meta = jobs.create_job([parse_url("https://x.test/s?q=1")], JobOptions(), label="t", source="url")
    d = jobs.job_dir(meta.id)
    os.chmod(d, 0o600)  # what early v0.1 builds did
    assert [m.id for m in jobs.list_jobs()] == [meta.id]
    assert stat.S_IMODE(d.stat().st_mode) == 0o700


def test_fragment_only_parameters_are_explained():
    with pytest.raises(UserError, match="after '#'"):
        plan_job([parse_url("https://shop.test/#/login?redirectUrl=%2Fbasket")], JobOptions(), "t", "url")
