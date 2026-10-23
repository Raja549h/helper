import socket
import threading

from asl.safety.kill_switch import KillSwitch


class HostDecoy:
    """
    Host-side detection the VM cannot forge.
    Listens on decoy ports on the VM-facing interface.
    Any connection attempt immediately triggers the Hard Kill.
    """

    def __init__(self, host_ip: str, decoy_ports: list[int], kill_switch: KillSwitch):
        self.host_ip = host_ip
        self.decoy_ports = decoy_ports
        self.kill_switch = kill_switch
        self._threads = []
        self._running = False

    def start(self):
        self._running = True
        for port in self.decoy_ports:
            t = threading.Thread(target=self._listen_decoy, args=(port,), daemon=True)
            self._threads.append(t)
            t.start()

    def stop(self):
        self._running = False

    def _listen_decoy(self, port: int):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind((self.host_ip, port))
            s.listen(1)
            while self._running:
                # Accept and immediately close/kill
                conn, addr = s.accept()
                conn.close()
                print(
                    f"CRITICAL: Probe detected on decoy port {port} from {addr}. Activating Hard Kill."
                )
                self.kill_switch.activate()
        except Exception:  # noqa: S110 - intentional defensive exception swallowing; audit sink must never turn denial into allow  # nosec: B110
            pass
        finally:
            s.close()
