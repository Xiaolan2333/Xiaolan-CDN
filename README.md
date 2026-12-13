**Xiaolan-CDN**是一款使用`Go`+`MySQL`+`HTML`技术栈的CDN系统

# 使用

## 环境推荐

### 主控环境推荐

* **操作系统**：Debian 11~13
* **MySQL**：5.7及以上

### 节点环境推荐

* **操作系统**：Debian 11~13

## 安装

### 使用一键安装脚本（推荐）

#### 使用一键安装脚本安装主控

* 强烈建议使用**Debian 11~13**
* 此脚本不包含安装**MySQL**

在服务器上执行：

```Bash
apt update && apt install wget -y && wget https://github.com/Xiaolan2333/Xiaolan-CDN/releases/download/Xiaolan-CDN-V0.2.1/Xiaolan-CDN-Master-V0.2.1-Install.sh && bash Xiaolan-CDN-Master-V0.2.1-Install.sh
```

#### 使用一键安装脚本安装节点

* 强烈建议使用**Debian 11~13**

在服务器上执行：

```Bash
apt update && apt install wget -y && wget https://github.com/Xiaolan2333/Xiaolan-CDN/releases/download/Xiaolan-CDN-V0.2.1/Xiaolan-CDN-Node-V0.2.1-Install.sh && bash Xiaolan-CDN-Node-V0.2.1-Install.sh
```

#### 开启BBR拥塞控制算法（可选）

* 仅支持**基于KVM虚拟化使用官方编译内核的Debian 13系统的云服务器**
* 需使用``root``用户执行

在服务器上执行：

```Bash
wget https://github.com/Xiaolan2333/Xiaolan-CDN/releases/download/Enable-BBR/Enable-BBR.sh && bash Enable-BBR.sh
```

### 从源码运行

* 以**Debian**操作系统安装作为示例
* 需**root**或**sudo**权限
* 不包含安装`Go`环境

安装系统依赖：

```Bash
apt update && apt install wget unzip -y
```

新建文件夹并进入：

```Bash
mkdir Xiaolan-CDN && cd Xiaolan-CDN
```

下载源代码：

```Bash
wget https://github.com/Xiaolan2333/Xiaolan-CDN/archive/refs/heads/main.zip
```

解压源代码：

```Bash
unzip main.zip
```

下载Go依赖：

```Bash
go mod tidy
```

编译程序：

```Bash
go build -o bin/master ./cmd/master
go build -o bin/node ./cmd/node
```

编译完成的程序在`./bin`目录下，`master`为主控程序，`node`为节点程序。

运行需携带`-config`参数，例如：

```Bash
bin/master -config configs/master.json
```

# 配置文件

## 主控配置文件

```JSON
{
  "database": {
    "host": "${DB_HOST}",
    "port": ${DB_PORT},
    "user": "${DB_USER}",
    "password": "${DB_PASS}",
    "dbname": "${DB_NAME}"
  }
}
```

### 主控配置项说明

* **host**：MySQL数据库IP
* **port**：MySQL数据库端口
* **user**：MySQL数据库用户
* **password**：MySQL数据库用户密码
* **dbname**：MySQL数据库名

## 节点配置文件

```JSON
{
  "id": "${NODE_ID}",
  "port": "80",
  "https_port": "443",
  "admin_port": "${NODE_PORT}",
  "token": "${NODE_TOKEN}"
}
```

### 节点配置项说明

* **id**：节点ID
* **port**：HTTP监听端口
* **https_port**：HTTPS监听端口
* **admin_port**：管理面监听端口
* **token**：节点Token

注意：除`port`、`https_port`外，其它参数应与主控设置相同

# 许可证
本项目基于`MIT License`开源
