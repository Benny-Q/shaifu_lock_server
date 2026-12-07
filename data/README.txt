本目录是运行数据目录（容器内挂载为 /app/data）。

· 首次启动会自动创建 6 个数据库文件并初始化管理员 admin / admin123；
· 升级代码时请勿覆盖或删除本目录，账号/设备/房源/记录都在这里；
· 手工备份：bash install.sh backup  →  产物在 backups/ 下；
· 需要恢复出厂：bash install.sh reset --yes（会先自动备份）。

文件说明
  locks.db      主库（系统设置）
  accounts.db   登录账号与授权
  estate.db     区域 / 小区 / 房间
  residents.db  入住登记、住户微信绑定
  devices.db    设备 / 电子钥匙 / 开锁记录 / 报警 / 固件包与升级任务
  tasks.db      指令任务 / 报文日志
  firmware/     OTA 固件包
  backups/      数据库备份（页面备份与本脚本备份都在这里）
