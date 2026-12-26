CC      := x86_64-w64-mingw32-gcc
CFLAGS  := -O2 -Wall -Wextra -Wpedantic -municode -DWINVER=0x0A00 -D_WIN32_WINNT=0x0A00
LDFLAGS := -municode -mwindows -static-libgcc
LDLIBS  := -lbcrypt -lkernel32

TARGET  := sp-handoff.exe

.PHONY: all clean install

all: $(TARGET)

$(TARGET): main.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

clean:
	rm -f $(TARGET)

DATA_HOME := $(if $(XDG_DATA_HOME),$(XDG_DATA_HOME),$(HOME)/.local/share)
install: $(TARGET)
	install -Dm755 $< "$(DATA_HOME)/delima-win/shims/silver-palace/$(TARGET)"
