# -*- coding: utf-8 -*-
"""把 OCI 镜像目录（facefeature-latest-release-* 这种 blobs/index.json 结构）
打包成 docker load 能识别的 docker-archive tar，无需 skopeo / docker 环境。

用法:
    python3 tools/oci_to_docker_tar.py <oci目录> <输出.tar> [镜像tag]
    # 例：
    python3 tools/oci_to_docker_tar.py facefeature-latest-release-20250828 facefeature.tar
    docker load -i facefeature.tar        # 之后即可 docker compose 使用 facefeature:latest

说明:
- 老版 docker（如 19.03）不支持 `docker load` 读取 OCI 目录，必须先转成 docker-archive；
- 若有 skopeo，也可直接：
    skopeo copy oci:<oci目录> docker-archive:facefeature.tar:docker.io/library/facefeature:latest
"""
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile


def _blob(oci_dir, digest):
    return os.path.join(oci_dir, 'blobs', 'sha256', digest.split(':', 1)[1])


def _load(path):
    with open(path, 'rb') as f:
        return json.load(f)


def pick_manifest(oci_dir):
    """返回 linux/amd64 镜像的 manifest（兼容 index.json 嵌套 index 的情况）"""
    idx = _load(os.path.join(oci_dir, 'index.json'))

    def find_amd64(manifests):
        for m in manifests:
            p = m.get('platform') or {}
            if p.get('architecture') == 'amd64' and p.get('os') == 'linux':
                return m['digest']
        return None

    for m in idx.get('manifests', []):
        d = find_amd64([m])
        if d:
            return _load(_blob(oci_dir, d))
        if 'index' in m.get('mediaType', ''):
            inner = _load(_blob(oci_dir, m['digest']))
            d = find_amd64(inner.get('manifests', []))
            if d:
                return _load(_blob(oci_dir, d))
    raise SystemExit('未找到 linux/amd64 镜像层')


def build(oci_dir, out_tar, tag):
    oci_dir = os.path.abspath(oci_dir)
    man = pick_manifest(oci_dir)
    cfg_digest = man['config']['digest']
    cfg_path = _blob(oci_dir, cfg_digest)
    cfg = _load(cfg_path)
    cfg_hex = cfg_digest.split(':', 1)[1]
    diff_ids = [d.split(':', 1)[1] for d in cfg.get('rootfs', {}).get('diff_ids', [])]
    layers = man['layers']
    if diff_ids and len(diff_ids) != len(layers):
        raise SystemExit('层数量与 config.diff_ids 不一致，镜像可能损坏')

    tmpdir = tempfile.mkdtemp(prefix='oci2docker-')
    entries = []          # [(dir_name, tmp_tar_path)]
    try:
        for i, layer in enumerate(layers):
            dir_name = layer['digest'].split(':', 1)[1][:24]
            src = _blob(oci_dir, layer['digest'])
            dst = os.path.join(tmpdir, dir_name + '.tar')
            h = hashlib.sha256()
            with gzip.open(src, 'rb') as fin, open(dst, 'wb') as fout:
                while True:
                    chunk = fin.read(1024 * 1024)
                    if not chunk:
                        break
                    h.update(chunk)
                    fout.write(chunk)
            got = h.hexdigest()
            if diff_ids and got != diff_ids[i]:
                raise SystemExit('第 %d 层校验不一致：\n  实际 %s\n  期望 %s' % (i, got, diff_ids[i]))
            entries.append((dir_name, dst))
            print('  层 %d/%d 解压完成 %.1f MB (sha256 校验通过)'
                  % (i + 1, len(layers), os.path.getsize(dst) / 1048576.0))

        manifest = [{
            'Config': cfg_hex + '.json',
            'RepoTags': [tag],
            'Layers': [e[0] + '/layer.tar' for e in entries],
        }]
        name, version = (tag.split(':', 1) + ['latest'])[:2]
        repositories = {name.split('/')[-1]: {version: cfg_hex}}

        with tarfile.open(out_tar, 'w') as tf:
            def add_str(arcname, s):
                data = s.encode('utf-8')
                ti = tarfile.TarInfo(arcname)
                ti.size = len(data)
                ti.mtime = 0
                tf.addfile(ti, io.BytesIO(data))

            add_str('manifest.json', json.dumps(manifest))
            add_str('repositories', json.dumps(repositories))
            tf.add(cfg_path, arcname=cfg_hex + '.json')
            for dir_name, path in entries:
                tf.add(path, arcname=dir_name + '/layer.tar')
                add_str(dir_name + '/VERSION', '1.0')
    finally:
        for _, p in entries:
            try:
                os.remove(p)
            except OSError:
                pass
        try:
            os.rmdir(tmpdir)
        except OSError:
            pass

    print('已生成 %s（%.1f MB），镜像标签 %s'
          % (out_tar, os.path.getsize(out_tar) / 1048576.0, tag))
    print('导入命令：docker load -i %s' % out_tar)


if __name__ == '__main__':
    if len(sys.argv) < 3:
        print(__doc__)
        raise SystemExit(1)
    build(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else 'facefeature:latest')
