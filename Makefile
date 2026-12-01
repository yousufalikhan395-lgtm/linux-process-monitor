CC       ?= cc
CFLAGS   ?= -O2 -std=c11 -Wall -Wextra -pedantic
LDLIBS   += -lm
TARGET   := procmon
SRC      := src/main.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

test: $(TARGET)
	./$(TARGET) --once -i 1

check: $(SRC)
	$(CC) $(CFLAGS) -fsyntax-only $<

clean:
	rm -f $(TARGET)

install: $(TARGET)
	install -m 0755 $(TARGET) /usr/local/bin/$(TARGET)

.PHONY: all test check clean install
