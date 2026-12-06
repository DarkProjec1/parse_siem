"""
CLI entrypoint:

  python -m mac collector --mode log
  python -m mac normalizer
  python -m mac enricher
  python -m mac persistence
  python -m mac dispatcher
  python -m mac dashboard
"""

from __future__ import annotations

import argparse
import asyncio
import sys


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mac",
        description="Multi-Agent Security Collector",
    )
    sub = parser.add_subparsers(dest="agent", required=True)

    # collector
    p_col = sub.add_parser("collector", help="Collector agent (N instances)")
    p_col.add_argument(
        "--mode",
        choices=["log", "ti", "file", "netflow", "dataset"],
        default=None,
        help="Collection mode (or COLLECTOR_MODE env)",
    )

    sub.add_parser("dispatcher", help="Dispatcher / orchestrator")
    sub.add_parser("normalizer", help="Normalizer agent")
    sub.add_parser("enricher", help="Enricher agent")
    sub.add_parser("persistence", help="Persistence agent")
    sub.add_parser("dashboard", help="Browser view of queues and iasb_events")

    return parser


async def _run(agent_name: str, mode: str | None = None) -> None:
    if agent_name == "collector":
        from mac.agents.collector import CollectorAgent

        agent = CollectorAgent(mode=mode)
    elif agent_name == "dispatcher":
        from mac.agents.dispatcher import DispatcherAgent

        agent = DispatcherAgent()
    elif agent_name == "normalizer":
        from mac.agents.normalizer import NormalizerAgent

        agent = NormalizerAgent()
    elif agent_name == "enricher":
        from mac.agents.enricher import EnricherAgent

        agent = EnricherAgent()
    elif agent_name == "persistence":
        from mac.agents.persistence import PersistenceAgent

        agent = PersistenceAgent()
    else:
        print(f"Unknown agent: {agent_name}", file=sys.stderr)
        sys.exit(1)

    agent.install_signal_handlers()
    await agent.start()


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if args.agent == "dashboard":
        from mac.web.app import main as dashboard_main

        dashboard_main()
        return
    mode = getattr(args, "mode", None)
    asyncio.run(_run(args.agent, mode=mode))


if __name__ == "__main__":
    main()
