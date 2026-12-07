"""AOSP verification against the installed Nexus app; no production network required."""

import time


def check_local_sensor_pilot(device, poll, package, vpn):
    position = device.text_position

    def by_id(name, text=None):
        return position(text, content_description=name)

    def tap(name):
        x, y = poll(f"传感器试验可操作：{name}", lambda: by_id(name), timeout=12)
        device.shell(f"input tap {x} {y}")

    def require_empty():
        if by_id("local_sensor_values"):
            raise RuntimeError("未获本次采样选择或已停止后不得显示传感器数据")

    def active_sample():
        return by_id("local_sensor_values") and by_id("local_sensor_status", "正在采样（仅本机）")

    def begin():
        tap("local_sensor_start")
        poll("只有手动开始后才显示真实三轴采样", active_sample, timeout=12)

    device.select_primary_tab(4, "安全设置")
    tap("local_sensor_pilot")
    try:
        poll("传感器默认为关闭", lambda: by_id("local_sensor_status", "未采样"), timeout=12)
        # Wait long enough that a default-on listener would expose its sample.
        time.sleep(1)
        require_empty()

        begin()
        tap("local_sensor_stop")
        poll("手动停用立即清除", lambda: by_id("local_sensor_status", "已停止，采样值已清除"), timeout=12)
        require_empty()

        begin()
        device.shell("input keyevent KEYCODE_HOME")
        # Let the pause/focus loss reach the process before bringing it back.
        time.sleep(1)
        device.shell(f"am start -W -n {package}/.MainActivity")
        poll("从后台返回不会恢复采样", lambda: by_id("local_sensor_status", "已离开窗口，采样已停止并清除")
             or by_id("local_sensor_status", "采样已停止并清除"), timeout=12)
        require_empty()

        begin()
        poll("15 秒后自动撤销采样", lambda: by_id("local_sensor_status", "采样超时，采样值已清除"), timeout=22)
        require_empty()
    finally:
        close = by_id("local_sensor_close")
        if close:
            device.shell(f"input tap {close[0]} {close[1]}")
    device.select_primary_tab(0, "总览")
    if not vpn or device.vpn_id() != vpn:
        raise RuntimeError("本机传感器试验不应重启 VPN")
