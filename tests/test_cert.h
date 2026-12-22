#ifndef TEST_CERT_H
#define TEST_CERT_H

/* Self-signed localhost cert/key, generated for the unit-test mock TLS
 * server only. Not a secret and not used by the daemon. */

static const char TEST_CERT_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDJTCCAg2gAwIBAgIUBoy9L0ibXoe+DEaJPdrC84bBNUwwDQYJKoZIhvcNAQEL\n"
    "BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIyMjEyNDIxMFoXDTM2MTIx\n"
    "OTEyNDIxMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF\n"
    "AAOCAQ8AMIIBCgKCAQEA0RD7+0Pbpag4KbSiz+KLMKsVvk/v5WB4metPs/ZvBnzo\n"
    "mdyc9sP0mCeZ6UIInq8nxiIviqFe23zPBzy/eQG1eW7OSO0lUJWz1JfqZH/fxeua\n"
    "ysEDcH4bzQX4k+MxKkOpnZeMbYci4FqwmxI7LUNfRYJNERho0N6ghTx6XGa8Rckv\n"
    "do8oqDeEoYDMJR33OWu2TIc9C7d7dR/BYrSS1jbhXriif3Aw8h8H7+AYXc16fVnt\n"
    "eeTPZMzlTU846EOuQ+4UZMhmAWrcdNTfJtFBopk6kEWlMS48gkqTeqWH/t0YY1gI\n"
    "O4quLP/7vnLD779UW2hK+fE52j6dmu9B4dm9N1D7RwIDAQABo28wbTAdBgNVHQ4E\n"
    "FgQUrwqoXuYjIt83tz/wYwrYeXonrcowHwYDVR0jBBgwFoAUrwqoXuYjIt83tz/w\n"
    "YwrYeXonrcowDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH\n"
    "BH8AAAEwDQYJKoZIhvcNAQELBQADggEBAA1gOTC3pLErWVDH9IRVTC5q+NjJrU2I\n"
    "9skexaNULovJtJsCkCGtPSBXG2dCwIGBa0zgVFeYeIzH7AIoPRgwhKdhU1hdDQY2\n"
    "f3pfus9EhlUUDA1LmyaDOzSML6abb2UiUU6B7TWVZVb7NYGeINanNdJeQYQ7CKxY\n"
    "8/YURPH2Dfkem/qRXz1eOBGzdeHNmsWZSuzoeXgaWfnw9xg5y066Qd4A/0fLK4Zo\n"
    "YUGqMdxHcNCGY+OVFyLCrB4AHYVyOPaBwc+5AD6chvgElyhtzVbp1egdIhJiwW/r\n"
    "PNtuGPQvyCTJSGUwc5gV0XyP25Cd5UVgnuZ+JpH6HgBrUGCht9vCVxg=\n"
    "-----END CERTIFICATE-----\n"
    ;

static const char TEST_KEY_PEM[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDREPv7Q9ulqDgp\n"
    "tKLP4oswqxW+T+/lYHiZ60+z9m8GfOiZ3Jz2w/SYJ5npQgieryfGIi+KoV7bfM8H\n"
    "PL95AbV5bs5I7SVQlbPUl+pkf9/F65rKwQNwfhvNBfiT4zEqQ6mdl4xthyLgWrCb\n"
    "EjstQ19Fgk0RGGjQ3qCFPHpcZrxFyS92jyioN4ShgMwlHfc5a7ZMhz0Lt3t1H8Fi\n"
    "tJLWNuFeuKJ/cDDyHwfv4BhdzXp9We155M9kzOVNTzjoQ65D7hRkyGYBatx01N8m\n"
    "0UGimTqQRaUxLjyCSpN6pYf+3RhjWAg7iq4s//u+csPvv1RbaEr58TnaPp2a70Hh\n"
    "2b03UPtHAgMBAAECggEAGTP3dIRrK666SojMocv5JJ5TSjR/woKdN0zvOE4qdzlC\n"
    "nx3BzFu2Fkub2ctMl7iczl1bptYqRcJngMNZf8BtfJyXgKIZ//t0CNphdskVlFoB\n"
    "OJUJEZwaRN6F52oZiLNMdMOKub9zPGGibadGe//lsc7x9HAhXqCf8D/ork/yPWU6\n"
    "FzSOinzVowHrPWKteo1YtYElBjPnv2pmZ6SN5kGe3DhU2fuxbRRIFTATDMbQZMIJ\n"
    "bQvyt+0G+A8OSE7dS1OLCwqnrQJIoj+7MTcO4pBnw9aM7VvTnsr01MytEzabnA1P\n"
    "/tpJ7MlQftidJopvUq5RqLnDAkzHf4mHiSvPbIEw1QKBgQD0aRR+FQi0qVsu7psd\n"
    "nNWq9DSzbViLWeaSASyezELqEQGO0487+9M/cgUZnplxsXXalCaPYgvvRVZvdGkf\n"
    "FJgLJB/bTpiptvR+16aPqp1KYONGGuVfNTpuXjX//6cIlz6gLtJiWoiY8SCSo6e5\n"
    "4gO+sU06EEYYkwIfiK46knLOGwKBgQDa+tveC7GWP5wnC6UF/xCE7Qpwn+mLHKkY\n"
    "Pmx5YidBl7eoZBrIcp6h5o+JeBEdVm6n0ahJ1Txa6kYOmuDf5QZo875PP/hMrePU\n"
    "O5ZVsnhjNTkIZU6udWb/SdknJdyvCWReiLeO4LMgwm4bnVcJZvNrBUb+s5IqQoa4\n"
    "2pONpp0qRQKBgQDQwQ+nwP92j1A6fcIvQM2e/oYk2rhODbNJ8YbS+1QL6AqUm04z\n"
    "xZthDVodz8DvwssOrotg3DWlYGu7Noqy6TwUB/7NqgvqqUGbNUYmX2uJI8f7EO3o\n"
    "q+YEbqNgzFM2mzf6SQOYzgrt1sYjeXTA57KbJYT4mv3D74xYsr1dechlEQKBgQDV\n"
    "hSwkXCSiS44YaHtV2HqkEnpOjS7tLVoYQK4GwdVjWOuE729KKrFRTn6BXajagW/O\n"
    "hVlh/OEoCS2cihphVnEknx7fKZIUOq5fQGb7UtWebsQY0qeg5usyXDC4wmtn5XGP\n"
    "2CGb2K/xboRsusOmcFND9FZgfno0aL/yuXaM9XxkPQKBgErSrpXMy3+qBwlK+B0x\n"
    "cbzqRpgDPkhSyBUFhxboCjZgntjek4K4X4HxRfa9lFTuMLVTplhTlaGErH46taE+\n"
    "L8qVqqhSanW9Rh1JMGWHXouEaV5d0IEp63jMBYPc7ynB8sJV/23A+kiQgE2pJq/d\n"
    "YzdOs17QHRXEgzpqlPCc3Aeb\n"
    "-----END PRIVATE KEY-----\n"
    ;

#endif
