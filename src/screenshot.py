import os
from pathlib import Path
import asyncio
from concurrent.futures import ThreadPoolExecutor
import io
import base64
import hashlib
import logging
import threading
import time
from typing import Dict, Any, Optional

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Directory for saving screenshots
SCREENSHOT_DIR = Path(__file__).parent / "static" / "screenshots"
if not SCREENSHOT_DIR.exists():
    os.makedirs(SCREENSHOT_DIR)

# Thread pool for running selenium in background (reduced to 1 for stability)
_thread_pool = ThreadPoolExecutor(max_workers=1)

def _setup_selenium() -> Optional[Dict[str, Any]]:
    """Import and configure Selenium (lazy import to avoid startup issues)"""
    try:
        from selenium import webdriver
        from selenium.webdriver.firefox.service import Service
        from selenium.webdriver.firefox.options import Options
        from webdriver_manager.firefox import GeckoDriverManager
        from PIL import Image
        
        # Configure Firefox options
        options = Options()
        options.add_argument('--headless')
        options.add_argument('--no-sandbox')
        options.add_argument('--disable-dev-shm-usage')
        options.add_argument('--disable-gpu')
        options.add_argument('--window-size=1920,1080')
        
        # Set up Firefox preferences
        options.set_preference('browser.download.folderList', 2)
        options.set_preference('browser.download.manager.showWhenStarting', False)
        options.set_preference('browser.download.dir', str(SCREENSHOT_DIR))
        options.set_preference('browser.download.manager.showAlertOnComplete', False)
        options.set_preference('browser.download.panel.shown', False)
        options.set_preference('browser.helperApps.neverAsk.saveToDisk', 'image/png')
        options.set_preference('marionette.port', 0)  # Let Marionette choose a random port
        options.set_preference('network.http.connection-timeout', 10)
        options.set_preference('dom.ipc.processCount', 1)  # Reduce number of content processes
        
        # Disable features we don't need
        options.set_preference('app.update.enabled', False)
        options.set_preference('browser.search.update', False)
        options.set_preference('extensions.update.enabled', False)
        
        # Create a temporary Firefox profile
        from tempfile import mkdtemp
        profile_path = mkdtemp()
        options.add_argument(f'-profile {profile_path}')
        
        # Use local GeckoDriver
        driver_path = "/usr/local/bin/geckodriver"
        service = Service(driver_path, log_path=os.devnull)
            
        return {
            'webdriver': webdriver,
            'service': service,
            'options': options,
            'Image': Image,
            'profile_path': profile_path
        }
    except Exception as e:
        logger.error(f"Failed to initialize Selenium: {e}")
        return None



def _capture_screenshot_sync(url: str, timeout: int = 10) -> Dict[str, Any]:
    """Synchronous implementation of screenshot capture"""
    driver = None
    try:
        selenium = _setup_selenium()
        if not selenium:
            logger.warning("Screenshot disabled: Selenium setup failed")
            return {
                "success": False,
                "error": "Screenshot feature disabled",
                "preview": None
            }
        
        webdriver = selenium['webdriver']
        service = selenium['service']
        options = selenium['options']
        Image = selenium['Image']
        
        try:
            driver = webdriver.Firefox(service=service, options=options)
            driver.set_page_load_timeout(timeout)
            
            # Navigate to URL
            driver.get(url)
            driver.implicitly_wait(5)
            
            # Get page dimensions
            total_height = driver.execute_script("return document.body.parentNode.scrollHeight")
            total_width = driver.execute_script("return document.body.parentNode.scrollWidth")
            driver.set_window_size(total_width, total_height)
            
            # Take screenshot
            screenshot = driver.get_screenshot_as_png()
            
            # Create filename and save
            filename = f"{hashlib.md5(url.encode()).hexdigest()[:10]}.png"
            filepath = SCREENSHOT_DIR / filename
            
            # Process with PIL
            img = Image.open(io.BytesIO(screenshot))
            img.save(filepath)
            
            # Create thumbnail
            img_small = img.resize((300, 300), Image.Resampling.LANCZOS)
            buffered = io.BytesIO()
            img_small.save(buffered, format="PNG")
            img_base64 = base64.b64encode(buffered.getvalue()).decode()
            
            return {
                "success": True,
                "filepath": str(filepath),
                "preview": f"data:image/png;base64,{img_base64}"
            }
            
        except Exception as e:
            logger.warning(f"Screenshot capture failed: {str(e)}")
            return {
                "success": False,
                "error": str(e),
                "preview": None
            }
            
    except Exception as e:
        logger.error(f"Unexpected error in screenshot capture: {str(e)}")
        return {
            "success": False,
            "error": str(e),
            "preview": None
        }
        
    finally:
        if driver:
            try:
                # Close all windows
                for handle in driver.window_handles:
                    driver.switch_to.window(handle)
                    driver.close()
                
                # Quit driver
                driver.quit()
            except Exception as e:
                logger.error(f"Error closing driver: {e}")
            finally:
                try:
                    # Clean up temp profile
                    if selenium and 'profile_path' in selenium:
                        import shutil
                        shutil.rmtree(selenium['profile_path'], ignore_errors=True)
                except:
                    pass

async def capture_screenshot(url: str, timeout: int = 10) -> Dict[str, Any]:
    """Asynchronous wrapper for screenshot capture"""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(_thread_pool, _capture_screenshot_sync, url, timeout)

def cleanup_old_screenshots(max_age_days: int = 7, max_files: int = 1000) -> None:
    """Clean up old screenshot files"""
    try:
        files = list(SCREENSHOT_DIR.glob("*.png"))
        files.sort(key=lambda x: x.stat().st_mtime)
        
        # Remove old files
        current_time = time.time()
        max_age_seconds = max_age_days * 24 * 60 * 60
        
        for file in files:
            if current_time - file.stat().st_mtime > max_age_seconds:
                try:
                    file.unlink()
                except:
                    pass
        
        # If still too many files, remove oldest ones
        files = list(SCREENSHOT_DIR.glob("*.png"))
        if len(files) > max_files:
            files.sort(key=lambda x: x.stat().st_mtime)
            for file in files[:-max_files]:
                try:
                    file.unlink()
                except:
                    pass
                    
    except Exception as e:
        logger.error(f"Error cleaning up screenshots: {e}")

def init_screenshot_cleanup() -> None:
    """Initialize screenshot cleanup thread"""
    def cleanup_thread():
        while True:
            cleanup_old_screenshots()
            time.sleep(24 * 60 * 60)  # Run once per day
    
    thread = threading.Thread(target=cleanup_thread, daemon=True)
    thread.start()

def _kill_stale_firefox():
    """Kill any stale Firefox processes"""
    try:
        import psutil
        for proc in psutil.process_iter(['name']):
            try:
                if proc.info['name'] in ('firefox', 'geckodriver'):
                    proc.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    except ImportError:
        pass

def _capture_screenshot_sync(url: str, timeout=10):
    """
    Synchronous implementation of screenshot capture
    """
    driver = None
    try:
        # Kill any stale Firefox processes
        _kill_stale_firefox()
        
        # Initialize Selenium (lazy import)
        selenium = _setup_selenium()
        if not selenium:
            logger.warning("Screenshot disabled: Selenium setup failed")
            return {
                "success": False,
                "error": "Screenshot feature disabled",
                "preview": None
            }
        
        # Unpack Selenium components
        webdriver = selenium['webdriver']
        service = selenium['service']
        options = selenium['options']
        Image = selenium['Image']
        
        # Initialize Firefox driver with single attempt (no retries to avoid hanging)
        max_retries = 1  # Reduced to 1 to prevent hanging
        last_error = None
        success = False
        
        for attempt in range(max_retries):
            try:
                if driver:
                    try:
                        # Close all windows
                        for handle in driver.window_handles:
                            driver.switch_to.window(handle)
                            driver.close()
                        driver.quit()
                    except:
                        pass
                
                # Create driver with stricter timeout
                driver = webdriver.Firefox(
                    service=service,
                    options=options
                )
                driver.set_page_load_timeout(min(timeout, 5))  # Max 5 seconds
                success = True
                break
            except Exception as e:
                last_error = str(e)
                logger.warning(f"Screenshot attempt failed: {str(e)}")
                if attempt < max_retries - 1:
                    time.sleep(2 * (attempt + 1))  # Exponential backoff
                
        if not success:
            return {
                "success": False,
                "error": f"Failed to initialize browser after {max_retries} attempts: {last_error}",
                "preview": None
            }
            
        try:
            # Navigate to URL
            driver.get(url)
            
            # Wait for page to load
            driver.implicitly_wait(5)
            
            # Get page dimensions and set window size
            total_height = driver.execute_script("return document.body.parentNode.scrollHeight")
            total_width = driver.execute_script("return document.body.parentNode.scrollWidth")
            driver.set_window_size(total_width, total_height)
            
            # Take screenshot
            screenshot = driver.get_screenshot_as_png()
            
            # Create unique filename and save
            filename = f"{hashlib.md5(url.encode()).hexdigest()[:10]}.png"
            filepath = SCREENSHOT_DIR / filename
            
            # Process image with PIL
            img = Image.open(io.BytesIO(screenshot))
            
            # Save original screenshot
            img.save(filepath)
            
            # Create thumbnail for preview
            img_small = img.resize((300, 300), Image.Resampling.LANCZOS)
            
            # Convert thumbnail to base64
            buffered = io.BytesIO()
            img_small.save(buffered, format="PNG")
            img_base64 = base64.b64encode(buffered.getvalue()).decode()
            
            return {
                "success": True,
                "filepath": str(filepath),
                "preview": f"data:image/png;base64,{img_base64}"
            }
            
        except Exception as e:
            logger.error(f"Error capturing screenshot: {e}")
            return {
                "success": False,
                "error": f"Failed to capture screenshot: {str(e)}",
                "preview": None
            }
            
    except Exception as e:
        logger.error(f"Unexpected error in screenshot capture: {e}")
        return {
            "success": False,
            "error": f"Unexpected error: {str(e)}",
            "preview": None
        }
        
    finally:
        if driver:
            try:
                driver.quit()
            except:
                pass
