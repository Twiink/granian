import sys
from unittest.mock import Mock

import pytest

from granian.server.mp import MPServer, WorkerProcess


@pytest.mark.parametrize(('exit_code', 'should_count_error'), [(0, False), (2, True)])
def test_process_worker_exit_is_classified_before_respawn(exit_code, should_count_error, monkeypatch, capsys):
    server = MPServer('test:app', respawn_failed_workers=True)
    worker = WorkerProcess(server, 0, sys.exit, (exit_code,))
    server.wrks.append(worker)
    metrics = Mock(wraps=server._metrics)
    monkeypatch.setattr(server, '_metrics', metrics)

    def respawn(indices, _spawn_target, _target_loader):
        assert indices == [0]
        server.signal_handler_interrupt()

    monkeypatch.setattr(server, '_respawn_workers', respawn)
    worker.inner.start()
    try:
        worker.inner.join(timeout=5)
        assert worker.inner.exitcode == exit_code
        worker._watcher()
        assert server.main_loop_interrupt.is_set()
        server._serve_loop(None, None)
    finally:
        if worker.inner.is_alive():
            worker.kill()
            worker.inner.join()
        worker.inner.close()

    errors_logged = '[ERROR] Unexpected exit from worker-1' in capsys.readouterr().out
    assert (errors_logged, metrics.incr_respawn_err.call_count) == (should_count_error, int(should_count_error))
