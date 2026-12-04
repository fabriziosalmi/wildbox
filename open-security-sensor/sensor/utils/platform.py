"""
Platform detection and information utilities
"""

import platform
import os
import sys
import tempfile
from typing import Dict, Any

def get_platform_info() -> Dict[str, Any]:
    """Get comprehensive platform information"""
    
    info = {
        'system': platform.system(),
        'machine': platform.machine(),
        'processor': platform.processor(),
        'architecture': platform.architecture(),
        'platform': platform.platform(),
        'python_version': sys.version,
        'python_executable': sys.executable
    }
    
    # Operating system specific information
    if platform.system() == 'Linux':
        try:
            with open('/etc/os-release', 'r') as f:
                os_release = {}
                for line in f:
                    if '=' in line:
                        key, value = line.strip().split('=', 1)
                        os_release[key] = value.strip('"')
                info['os_release'] = os_release
        except FileNotFoundError:
            pass
        
        # Kernel version
        info['kernel_version'] = platform.release()
        
    elif platform.system() == 'Windows':
        info['windows_version'] = platform.win32_ver()
        info['windows_edition'] = platform.win32_edition()
        
    elif platform.system() == 'Darwin':  # macOS
        info['mac_version'] = platform.mac_ver()
    
    # Nothing of the account or of the environment (#777). This used to
    # hold the user's name, the home directory and the first entries of
    # PATH, which nothing read except the start-up log line.
    return info


def describe_platform() -> str:
    """What the sensor runs on, for its start-up log line: the system, its
    release, the architecture and the Python version.

    The line used to be the whole of ``get_platform_info()``, at INFO: with
    it the user's name, the home directory and ``PATH``, and on Linux every
    field of ``/etc/os-release``. A log that is shipped or pasted into a
    ticket carried them (#777).
    """
    return (
        f"{platform.system()} {platform.release()} ({platform.machine()}), "
        f"Python {platform.python_version()}"
    )

def is_windows() -> bool:
    """Check if running on Windows"""
    return platform.system() == 'Windows'

def is_linux() -> bool:
    """Check if running on Linux"""
    return platform.system() == 'Linux'

def is_macos() -> bool:
    """Check if running on macOS"""
    return platform.system() == 'Darwin'

def get_default_paths() -> Dict[str, str]:
    """Get default paths for the current platform"""
    
    if is_windows():
        return {
            # slopless-disable-next-line VBC-019 -- Windows fallback when PROGRAMFILES is unset
            'config_dir': os.path.join(os.environ.get('PROGRAMFILES', 'C:\\Program Files'), 'SecuritySensor'),
            'data_dir': os.path.join(os.environ.get('APPDATA', ''), 'SecuritySensor'),
            'log_dir': os.path.join(os.environ.get('APPDATA', ''), 'SecuritySensor', 'logs'),
            # slopless-disable-next-line VBC-019 -- Windows fallback when TEMP is unset
            'temp_dir': os.environ.get('TEMP', 'C:\\Windows\\Temp')
        }
    else:  # Unix-like (Linux, macOS)
        return {
            'config_dir': '/etc/security-sensor',
            'data_dir': '/var/lib/security-sensor',
            'log_dir': '/var/log/security-sensor',
            # Honor TMPDIR instead of hard-coding /tmp.
            'temp_dir': tempfile.gettempdir(),
        }
