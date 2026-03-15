"""
ShieldX management command: run_monitor
Usage: python manage.py run_monitor [--interface eth0] [--threshold 100] [--window 5] [--offenses 3]
"""
import logging
from django.core.management.base import BaseCommand
from monitor.controller import ShieldXController


def _setup_logging(verbose: bool = False) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)-8s] %(name)s: %(message)s",
    )


class Command(BaseCommand):
    help = "Start the ShieldX packet monitoring engine."

    def add_arguments(self, parser):
        parser.add_argument("-i", "--interface", default=None,
                            help="Network interface to sniff on (default: all)")
        parser.add_argument("-t", "--threshold", type=int, default=100,
                            help="Packets per window before flagging (default: 100)")
        parser.add_argument("-w", "--window", type=int, default=5,
                            help="Sliding-window duration in seconds (default: 5)")
        parser.add_argument("-o", "--offenses", type=int, default=3,
                            help="Offenses before auto-blacklist (default: 3)")
        parser.add_argument("-v2", "--verbose", action="store_true",
                            help="Enable DEBUG logging")

    def handle(self, *args, **options):
        _setup_logging(options["verbose"])
        self.stdout.write(self.style.SUCCESS(
            f"\n🛡️  ShieldX (Django) — starting monitor\n"
            f"   Interface : {options['interface'] or 'all'}\n"
            f"   Threshold : {options['threshold']} pkts/{options['window']}s\n"
            f"   Offenses  : {options['offenses']} before blacklist\n"
        ))
        controller = ShieldXController(
            interface=options["interface"],
            threshold=options["threshold"],
            window_seconds=options["window"],
            auto_blacklist_threshold=options["offenses"],
        )
        controller.start()
