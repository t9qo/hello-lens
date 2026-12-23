import socket,struct,subprocess,time,sys
s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)); s.bind(("lo",0)); s.settimeout(0.5)
p=subprocess.Popen(["./hs"]); out=open(sys.argv[1],"wb"); out.write(struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,262144,1)); n=0;t0=1735689600
while True:
    try: d,a=s.recvfrom(262144)
    except TimeoutError:
        if p.poll() is not None: break
        continue
    if a[2]==4: continue
    if d[23]!=6 or len(d)<54: continue
    n+=1; out.write(struct.pack("<IIII",t0,n*1000,len(d),len(d))+d)
print("frames",n)
