from apscheduler.schedulers.asyncio import AsyncIOScheduler

_scheduler: AsyncIOScheduler | None = None


def get_scheduler() -> AsyncIOScheduler:
    global _scheduler
    if _scheduler is None:
        _scheduler = AsyncIOScheduler()
    return _scheduler


async def _run_nightly_renewal() -> None:
    from app.engine import RenewalEngine
    await RenewalEngine().check_and_renew("scheduler")


def start_scheduler(check_time: str = "02:00") -> None:
    hour, minute = map(int, check_time.split(":"))
    scheduler = get_scheduler()
    scheduler.add_job(
        _run_nightly_renewal,
        trigger="cron",
        hour=hour,
        minute=minute,
        id="nightly_renewal",
        replace_existing=True,
    )
    if not scheduler.running:
        scheduler.start()


def stop_scheduler() -> None:
    s = get_scheduler()
    if s.running:
        s.shutdown(wait=False)
