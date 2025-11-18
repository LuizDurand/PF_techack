import os
from selenium.webdriver.firefox.options import Options

def default_firefox_options():
    os.environ.setdefault("MOZ_HEADLESS", "1")
    opts = Options()
    opts.add_argument("--headless")
    # Essas flags ajudam na estabilidade em containers
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--no-sandbox")
    return opts
