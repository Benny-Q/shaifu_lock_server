# -*- coding: utf-8 -*-
"""
晒福智能门锁模拟器
模拟锁设备接入平台 TCP 服务：自动注册上线、心跳、响应服务器指令、上报开锁/报警。

用法:
  python tools/simulator.py                          # 默认连接 127.0.0.1:9000
  python tools/simulator.py --host x.x.x.x --port 9000 --device 001105662123088104
  python tools/simulator.py --alarm 1                # 上线即发送一次报警(1=被撬)
  python tools/simulator.py --unlock                 # 上线即上报一条开锁记录
"""
import argparse
import asyncio
import random
import socket
import sys
import time
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from server import protocol as P  # noqa: E402


class LockSimulator:
    def __init__(self, host, port, device_id, phone='13564555869',
                 battery=80, alarm=None, unlock=False, hb=20):
        self.host = host
        self.port = port
        self.device_id = device_id
        self.phone = phone
        self.battery = battery
        self.alarm_code = alarm
        self.send_unlock = unlock
        self.hb = hb
        self.reader = None
        self.writer = None

    @property
    def dev_bytes(self):
        return P.ascii_field(self.device_id, 20)

    async def connect(self):
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        print(f'[SIM] 已连接 {self.host}:{self.port}  设备ID={self.device_id}')

    def send(self, cmd: int, payload: bytes, ts_ms: bytes = None):
        frame = P.build_frame(cmd, payload, ts_ms=ts_ms)
        self.writer.write(frame)
        print(f'[SIM →] {cmd:#04x} task={frame[4:10].hex().upper()} plain={payload.hex().upper()}')
        return frame

    async def heartbeat_loop(self):
        while True:
            await asyncio.sleep(self.hb)
            try:
                self.battery = max(5, self.battery - 1)
                self.send(0x12, bytes([0x12]) + self.dev_bytes
                          + bytes([self.battery, random.randint(15, 31)]))
            except Exception as e:
                print('[SIM] 心跳发送失败:', e)
                return

    def reply_11(self):
        # 命令字+设备ID20+电量+工作模式(1=蓝牙+nb)
        self.send(0x11, bytes([0x11]) + self.dev_bytes + bytes([self.battery, 1]))

    async def on_frame(self, f: P.Frame):
        plain = f.plain or b''
        c = f.cmd
        ts = f.ts  # 协议要求：设备应答回显下发指令的6字节时间戳（任务ID）
        print(f'[SIM ←] {c:#04x} task={ts.hex().upper()} plain={plain.hex().upper()}')
        if c == 0x21:                       # 获取设备信息
            self.reply_11()
        elif c == 0x41:                     # 开门
            self.send(0x31, bytes([0x31, 0x01]) + self.dev_bytes, ts_ms=ts)
            await asyncio.sleep(0.4)
            self.report_unlock(method=6)    # NB开门
        elif c == 0x23:                     # 注册设备：回 0x13 成功（结果=1）
            self.send(0x13, bytes([0x13, 0x01, 0x00]) + self.dev_bytes, ts_ms=ts)
        elif c == 0x63:                     # 操作用户信息
            self.send(0x53, bytes([0x53, 0x01]) + self.dev_bytes
                      + bytes([20]) + b'\xff' * 10, ts_ms=ts)
        elif c == 0x26:                     # 恢复出厂
            self.send(0x16, bytes([0x16]) + self.dev_bytes + bytes([1])
                      + P.ascii_field(self.phone, 11), ts_ms=ts)
        elif c == 0x27:                     # 设置IP
            self.send(0x17, bytes([0x17, 0x01]) + self.dev_bytes, ts_ms=ts)
        elif c == 0x65:                     # 解绑
            self.send(0x55, bytes([0x55]) + self.dev_bytes + bytes([1])
                      + P.ascii_field(self.phone, 11)
                      + P.ascii_field('123456', 6), ts_ms=ts)
        elif c == 0x67:                     # 功能查询
            self.send(0x57, bytes([0x57]) + self.dev_bytes
                      + bytes([self.battery, 20]) + b'\x00\x02' + b'\x00' + b'\x01', ts_ms=ts)
        elif c == 0x44:                     # 查SIM
            self.send(0x34, bytes([0x34]) + P.ascii_field('89860119123456789012', 20), ts_ms=ts)
        elif c == 0x45:                     # 查IMEI
            self.send(0x35, bytes([0x35]) + P.ascii_field('8601230512345678', 20), ts_ms=ts)
        elif c == 0x46:                     # 查固件版本
            ver_name = b'2.0.0' + b'\xff' * 5
            model = b'RC-NBG1' + b'\xff' * 3
            self.send(0x36, bytes([0x36]) + (0x0200).to_bytes(2, 'big')
                      + ver_name + model + bytes([self.battery]) + self.dev_bytes, ts_ms=ts)
        elif c == 0x82:                     # wifi配网
            self.send(0x72, bytes([0x72, 0x01]), ts_ms=ts)
        elif c == 0xA4:                     # 雷达波
            self.send(0xB4, bytes([0xB4]) + self.dev_bytes + bytes([1]), ts_ms=ts)
        elif c == 0x02:                     # OTA应答
            print('[SIM] OTA: 无更新' if plain[1:2] == b'\x00' else '[SIM] OTA: 有更新')

    def report_unlock(self, method=2):
        """0x54 开锁信息上报"""
        pwd = b'\x12\x34\x56\xff\xff\xff\xff\xff\xff\xff'
        ts = int(time.time()).to_bytes(4, 'big')
        self.send(0x54, (bytes([0x54]) + P.ascii_field(self.phone, 11)
                         + bytes([20]) + ts + bytes([method]) + bytes([self.battery])
                         + self.dev_bytes + pwd))
        print(f'[SIM] 已上报开锁记录: {P.UNLOCK_METHODS.get(method, method)}')

    def report_alarm(self, code):
        """0x15 报警"""
        ts = int(time.time()).to_bytes(4, 'big')
        self.send(0x15, (bytes([0x15]) + bytes([20]) + ts + self.dev_bytes
                         + bytes([code]) + bytes([self.battery])))
        print(f'[SIM] 已上报报警: {P.ALARM_CODES.get(code, code)}')

    async def run(self):
        await self.connect()
        # 模拟锁上电先请求服务器IP，再上报设备信息
        self.send(0x71, bytes([0x71]) + self.dev_bytes)
        await asyncio.sleep(0.3)
        self.reply_11()
        await asyncio.sleep(0.5)
        if self.alarm_code:
            self.report_alarm(self.alarm_code)
        if self.send_unlock:
            self.report_unlock(2)
        hb = asyncio.create_task(self.heartbeat_loop())
        buf = b''
        try:
            while True:
                data = await self.reader.read(4096)
                if not data:
                    print('[SIM] 连接被服务器关闭')
                    break
                buf += data
                frames, buf, _junk = P.parse_frames(buf)
                for f in frames:
                    await self.on_frame(f)
        except Exception as e:
            print('[SIM] 异常退出:', e)
        finally:
            hb.cancel()


def main():
    ap = argparse.ArgumentParser(description='晒福智能门锁模拟器')
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=9000)
    ap.add_argument('--device', default='001105662123088104')
    ap.add_argument('--phone', default='13564555869')
    ap.add_argument('--battery', type=int, default=80)
    ap.add_argument('--alarm', type=int, default=None,
                    help='上线后发送一次报警，代码1-18')
    ap.add_argument('--unlock', action='store_true', help='上线后上报一条开锁记录')
    ap.add_argument('--hb', type=int, default=20, help='心跳间隔秒数（默认20，调试队列可设 5）')
    args = ap.parse_args()
    try:
        asyncio.run(LockSimulator(args.host, args.port, args.device, args.phone,
                                  args.battery, args.alarm, args.unlock, args.hb).run())
    except KeyboardInterrupt:
        print('\n[SIM] 退出')


if __name__ == '__main__':
    main()
