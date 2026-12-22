all: appender.s host.c
	gcc -m32 -no-pie -g appender.s -o /tmp/appender
	gcc -m32 -no-pie host.c -o /tmp/host
	mkdir -p detect
	gcc -m32 detector.c -o detect/detector
	cp -r detect /tmp
	cp info.sh /tmp
	@echo -n "text size = "
	@size /tmp/appender | tail -n 1 | awk '{print $$1}'
	@echo -n "***********\n Now go to /tmp to run the virus \n*************\n"

clean:
	rm -rf /tmp/appender /tmp/host /tmp/info.sh /tmp/detect detect