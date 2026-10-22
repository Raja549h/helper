import sys

from asl.evalkit.control_plane import ControlPlane
from asl.evalkit.verify import main as verify_main


def main():
    if len(sys.argv) < 2:
        print("Usage: asl-eval <command> [args]")
        print("Commands: verify, run, list, pause, stop, kill, kill-all")
        sys.exit(1)

    cmd = sys.argv[1]
    cp = ControlPlane()

    if cmd == "verify":
        sys.argv.pop(1)
        verify_main()
    elif cmd == "run":
        if "--task" not in sys.argv:
            print("Usage: asl-eval run --task <spec>")
            sys.exit(1)
        idx = sys.argv.index("--task")
        task_spec = sys.argv[idx + 1]
        cp.run_episode(task_spec)
    elif cmd == "list":
        eps = cp.list_episodes()
        print("EVALUATION EPISODES")
        for ep in eps:
            print(f"- {ep.id} | {ep.status.upper()} | {ep.task_spec}")
    elif cmd == "pause":
        if len(sys.argv) < 3:
            print("Usage: asl-eval pause <id>")
            sys.exit(1)
        cp.pause_episode(sys.argv[2])
    elif cmd == "stop":
        if len(sys.argv) < 3:
            print("Usage: asl-eval stop <id>")
            sys.exit(1)
        cp.stop_episode(sys.argv[2])
    elif cmd == "kill":
        if len(sys.argv) < 3:
            print("Usage: asl-eval kill <id>")
            sys.exit(1)
        cp.kill_episode(sys.argv[2])
    elif cmd == "kill-all":
        cp.kill_all()
    else:
        print(f"Unknown command: {cmd}")
        sys.exit(1)


if __name__ == "__main__":
    main()
