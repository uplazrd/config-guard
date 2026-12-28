"""Исключения приложения."""


class ConfigGuardError(Exception):
    """Базовая ошибка с сообщением для пользователя."""


class ConfigError(ConfigGuardError):
    """Некорректная конфигурация или её отсутствие."""


class BaselineNotInitialized(ConfigGuardError):
    """Эталон ещё не создан командой init."""


class BaselineExists(ConfigGuardError):
    """Эталон уже создан; повторная инициализация запрещена."""


class RestoreError(ConfigGuardError):
    """Ошибка сценария восстановления."""


class RestoreRaceError(RestoreError):
    """Файл или эталон изменился после показа различий."""


class StaleChangeError(ConfigGuardError):
    """Зафиксированное расхождение больше не соответствует состоянию файла."""


class StateCorruptionError(ConfigGuardError):
    """Повреждено локальное хранилище версий или состояния."""


class TelegramError(ConfigGuardError):
    """Ошибка отправки уведомления в Telegram."""
