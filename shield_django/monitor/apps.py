from django.apps import AppConfig


class MonitorConfig(AppConfig):
    """
    ShieldX Monitor application configuration.

    Connects Django signals on startup so that every new ``DetectionEvent``
    automatically triggers an LLM explanation via Ollama.
    """

    name           = "monitor"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self) -> None:
        """Import signals module to register all signal handlers."""
        import monitor.signals  # noqa: F401  — side-effect import
