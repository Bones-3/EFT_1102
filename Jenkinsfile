pipeline {
  agent any 
  
  stages {
    stage('Checkout') {
      steps { checkout scm }
    }
    
    stage('Build') {
      steps {
        sh '''
          python3 -m venv venv
          venv/bin/pip install -r requirements.txt
        '''
      }
    }
    
    stage('Deploy') {
      steps {
        sh '''
          [ -f app.pid ] && kill $(cat app.pid) || true
          rm -f example.db
          venv/bin/python create_db.py
          JENKINS_NODE_COOKIE=dontKillMe nohup venv/bin/python vulnerable_flask_app.py > app.log 2>&1 &
          echo $! > app.pid
          sleep 5
          curl -f -s -o /dev/null http://localhost:5000/ || { cat app.log; exit 1; }
        '''
      }
    }

    stage('ZAP') {
      steps {
        sh '''
          rm -f zap.html
          docker rm -f zap || true
          docker volume rm -f zapwrk || true
          docker volume create zapwrk
          docker run --name zap -u 0 --network container:jenkins -v zapwrk:/zap/wrk ghcr.io/zaproxy/zaproxy:stable zap-full-scan.py -t http://localhost:5000 -r zap.html || true
          docker cp zap:/zap/wrk/zap.html .
          docker rm zap
        '''
      }
    }
  }

  post {
    always { archiveArtifacts artifacts: 'app.log, zap.html', allowEmptyArchive: true }
  }
}
