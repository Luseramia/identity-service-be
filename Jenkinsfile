pipeline {
    agent {
        kubernetes {
            yaml '''
apiVersion: v1
kind: Pod
metadata:
  annotations:
    consul.hashicorp.com/connect-inject: "false"
spec:
  serviceAccountName: kaniko
  containers:
    - name: kaniko
      image: gcr.io/kaniko-project/executor:debug
      command: ["sleep"]
      args: ["99d"]
      tty: true
      volumeMounts:
        - name: ci-workspace
          mountPath: /ci-workspace
        - name: docker-config
          mountPath: /kaniko/.docker
    - name: helper
      image: alpine/git:latest
      command: ["sleep"]
      args: ["99d"]
      tty: true
      volumeMounts:
        - name: ci-workspace
          mountPath: /ci-workspace
    - name: bun
      image: oven/bun:1.2.14
      command: ["sleep"]
      args: ["infinity"]
      tty: true
      volumeMounts:
        - name: ci-workspace
          mountPath: /ci-workspace
  volumes:
    - name: ci-workspace
      emptyDir: {}
    - name: docker-config
      emptyDir: {}
'''
        }
    }

    parameters {
        booleanParam(name: 'DEPLOY', defaultValue: true, description: 'Off = test, build and push the image only; the running system is not changed.')
    }

    options {
        skipDefaultCheckout(true)
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '20'))
        timestamps()
        timeout(time: 30, unit: 'MINUTES')
    }

    environment {
        APP_REPO = 'git@github.com:Luseramia/identity-service-be.git'
        DEPLOY_REPO = 'git@github.com:Luseramia/k8s-project-helm.git'
        GIT_BRANCH = 'main'
        DEPLOY_DIR = 'identity-service-be'
        MANIFESTS = 'deployment.yaml migrations-job.yaml'
        REGISTRY = 'registry.registry.svc.cluster.local:5000'
        IMAGE_NAME = 'identity-service-be'
        TAG = "${BUILD_NUMBER}"
        N8N_WEBHOOK = 'http://n8n.n8n.svc.cluster.local:443/webhook/jenkins-notify'
    }

    stages {
        stage('Checkout') {
            steps {
                container('helper') {
                    withCredentials([sshUserPrivateKey(credentialsId: 'github_key', keyFileVariable: 'KEY')]) {
                        sh '''
                            set -eu
                            mkdir -p "$HOME/.ssh"
                            chmod 700 "$HOME/.ssh"
                            ssh-keyscan -p 443 ssh.github.com > "$HOME/.ssh/known_hosts" 2>/dev/null
                            export GIT_SSH_COMMAND="ssh -i '$KEY' -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o HostName=ssh.github.com -p 443"
                            git clone --branch "$GIT_BRANCH" --single-branch "$APP_REPO" /ci-workspace/source
                            git config --global --add safe.directory /ci-workspace/source
                            git -C /ci-workspace/source log -1 --oneline
                            test -f /ci-workspace/source/Dockerfile
                        '''
                    }
                }
            }
        }

        stage('Typecheck and test') {
            steps {
                container('bun') {
                    sh '''
                        set -eu
                        cp -r /ci-workspace/source /tmp/check
                        cd /tmp/check
                        bun install --frozen-lockfile
                        bun run typecheck
                        bun run test
                    '''
                }
            }
        }

        stage('Build and push image') {
            steps {
                container('kaniko') {
                    sh '''
                        set -eu
                        /kaniko/executor --context=/ci-workspace/source --dockerfile=/ci-workspace/source/Dockerfile --destination="$REGISTRY/$IMAGE_NAME:$TAG" --insecure --skip-tls-verify --cache=true
                    '''
                }
            }
        }

        stage('Update deployment in Git') {
            when { expression { return params.DEPLOY } }
            steps {
                container('helper') {
                    withCredentials([sshUserPrivateKey(credentialsId: 'github_key', keyFileVariable: 'KEY')]) {
                        sh '''
                            set -eu
                            export GIT_SSH_COMMAND="ssh -i '$KEY' -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o HostName=ssh.github.com -p 443"
                            git config --global --add safe.directory /ci-workspace/deploy
                            git clone --branch "$GIT_BRANCH" --single-branch "$DEPLOY_REPO" /ci-workspace/deploy
                            cd "/ci-workspace/deploy/$DEPLOY_DIR"
                            for f in $MANIFESTS; do
                                test "$(grep -c "image: $REGISTRY/$IMAGE_NAME:" "$f")" = 1
                                sed -i "s|image: $REGISTRY/$IMAGE_NAME:.*|image: $REGISTRY/$IMAGE_NAME:$TAG|" "$f"
                            done
                            git diff --stat
                            git config user.name 'Jenkins CI'
                            git config user.email 'jenkins@ci.local'
                            git add -- $MANIFESTS
                            if git diff --cached --quiet; then
                                echo 'Deployment already uses this image.'
                                exit 0
                            fi
                            git commit -m "Deploy $IMAGE_NAME:$TAG"
                            # Other jobs push to this repository too.
                            for i in 1 2 3; do
                                git pull --rebase origin "$GIT_BRANCH"
                                if git push origin "$GIT_BRANCH"; then exit 0; fi
                                sleep 3
                            done
                            echo 'Unable to push the new image tag.'
                            exit 1
                        '''
                    }
                }
            }
        }
    }

    post {
        success { script { notifyN8n('success') } }
        failure { script { notifyN8n('failed') } }
    }
}

// Argo CD syncs the new tag from Git by itself, so no Argo CD token is used here.
def notifyN8n(String status) {
    def mode = params.DEPLOY ? 'deploy' : 'build only'
    writeFile file: 'n8n-payload.json', text: groovy.json.JsonOutput.toJson([
        job: env.JOB_NAME, build: env.BUILD_NUMBER, url: env.BUILD_URL,
        stage: 'Pipeline', status: status, message: "Build #${env.BUILD_NUMBER} (${mode}): ${status}".toString()
    ])
    container('helper') {
        sh '''
            command -v curl >/dev/null 2>&1 || apk add --no-cache curl >/dev/null 2>&1 || true
            curl -s -m 15 -o /dev/null -w 'notify HTTP %{http_code}' -X POST "$N8N_WEBHOOK" -H 'Content-Type: application/json' --data @n8n-payload.json || echo 'Notification failed (ignored)'
        '''
    }
}
