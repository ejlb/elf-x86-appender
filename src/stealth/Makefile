all: stealth.s host.c
	gcc -m32 -no-pie -g stealth.s -o /tmp/stealth
	gcc -m32 -no-pie host.c -o /tmp/host
	mkdir -p detect
	gcc -m32 detector.c -o detect/detector
	cp -r detect /tmp
	cp info.sh /tmp
	@echo -n "text size = "
	@size /tmp/stealth | tail -n 1 | awk '{print $$1}'
	@echo -n "***********\n Now go to /tmp to run the virus \n*************\n"

clean:
	rm -rf /tmp/stealth /tmp/host /tmp/info.sh /tmp/detect detect